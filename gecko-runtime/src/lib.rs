//! # gecko-runtime
//!
//! The library behind the `gecko` command line: configuration, the typed
//! [`RuntimeError`], progress reporting through an [`Observer`], and the operations
//! the commands run. It prints nothing itself.

#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::fmt;
use std::sync::{Arc, OnceLock};

use gecko_engine::db::router::{DbConfig, DbError, SharedConnection, TypeDbRouter};
use gecko_extension_api::GeckoExtension;

pub mod bounded;
pub(crate) mod builder;
pub(crate) mod cache;
pub mod check;
pub mod config;
pub mod doctor;
pub(crate) mod editor;
pub mod error;
pub(crate) mod files;
pub(crate) mod http;
#[cfg(feature = "logging")]
pub mod logging;
pub mod observer;
#[cfg(unix)]
pub(crate) mod opendir;
pub(crate) mod ops;
pub mod orchestrator;
pub(crate) mod owner;
pub(crate) mod patience;
pub mod policy;
pub mod private_file;
#[cfg(test)]
pub(crate) mod prop;
#[cfg(feature = "schema")]
pub mod schema;

pub use builder::{BridgeContext, EdgeWriterLookup, GeckoRuntimeBuilder};
pub use config::{ActorName, ActorNameError, CheckConfig, GeckoConfig, PendingConfig, StartedWith};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    ActiveClaim, AnalyticReport, DEFAULT_WINDOW_SECONDS, DetectionBasis, DetectionDetail,
    Disposition, EndReason, EndedClaim, MAX_DISPOSITIONS, MAX_ENDED_CLAIMS, PlatformCheckStatus,
    PlatformTelemetry, RequirementMet, RequirementReport, RuleClaimCell, RulePrecision, RuleStatus,
    RuleSummary, ScheduledEnding, SensorRef, TechniqueBrief, TechniqueRef, TechniqueTelemetry,
    TierCounts, VerdictCounts,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    AllCounts, AttributedRef, FlowHead, FlowNext, FlowOtherTechnique, FlowReport, FlowStep,
    FlowTechnique, GivenAs, HeldReport, HeldTechnique, Link, LinkCounts, LoadedCollection, Matched,
    MatchedKind, Named, NamedBy, OtherCounts, OtherTechnique, PlatformCheck, RelatedProcedure,
    RelatedTechnique, RelatedThreatRow, RelatedUse, Relation, ReplySource, ReportCounts,
    ReportIndicator, ReportOther, ReportOtherTechnique, ReportRelatedTechnique, ReportStatement,
    ReportTechnique, ReportThreat, ReportVulnerability, RowUse, RuleRef, Said, Says, SourceCounts,
    SourceReport, SourceReportRow, SourceReports, StepKind, StepRelated, Threat, ThreatBasis,
    ThreatClaim, ThreatCounts, ThreatObject, ThreatProcedure, ThreatRef, ThreatReport, ThreatRow,
    ThreatSoftware, ThreatSource, ThreatTechnique, ThreatUse, Threats, ThroughCampaign, UsedBy,
    Via,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    BlindAnalytic, Blinded, BlindedDetection, ClaimProcedure, ClaimRef, ClaimReply, CoverageGaps,
    DetectionVerdict, DispositionReply, LogSourceToAdd, MAX_WINDOW_SECONDS, MissingLogSource,
    Precision, PrecisionWindow, PromoteClaimReply, RetiredTechnique, ReviseDispositionReply,
    SensorRow, Sensors, SourceRecommendation, SourceStep, StaleComponent, SubTechniqueCount,
    TacticCoverage, UndetectedTechnique, UnfixableClaim, UnfixableReason,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    CellStatus, ClaimCell, LAYER_VERSION, Matrix, MatrixBasis, MatrixCell, MatrixRow, MatrixTactic,
    MatrixTotals, NAVIGATOR_VERSION, NavigatorFilters, NavigatorLayer, NavigatorLegendItem,
    NavigatorMetadata, NavigatorTechnique, NavigatorVersions, OverlayCounts, OverlayMatch,
    OverlaySummary, PlatformCell, ReferenceBasis, RetiredClaim, StatusCounts,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    DEFAULT_STIX_PAGE, EdgeClaim, EdgeKind, GraphEdge, GraphNode, MAX_STIX_PAGE, NeighborhoodBasis,
    StixKind, StixRow, Truncation,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::detect::{
    Finding, FindingFields, FindingHunt, FindingOutcome, Findings, FindingsBasis, HuntShown,
    MapPlatform, MapRule, MapStart, MapTechnique, OtherWays, ProcedureClaim, ProcedureRow,
    Procedures, ProceduresBasis, ReachCounts, RecordFindingReply, ReviseFindingReply, SensorCheck,
    TelemetryMap, WithoutFindings,
};
#[cfg(feature = "cyber")]
pub use cyber_gecko::intel::resolve::{IntelSourceRow, Listed, OnlyHere, Recognised, RetiredId};
#[cfg(feature = "cyber")]
pub use cyber_gecko::intel::{Marking, When};
pub use editor::{
    ConceptFile, EditableBundle, EditableBundlesOutcome, FileEdit, FilePreview, PermissionForecast,
    SavedFile, SyncForecast, SyncedConcept,
};
pub use error::{ErrorCode, ErrorEnvelope, RuntimeError};
pub use gecko_engine::db::router::TlsMode;
pub use gecko_engine::db::surface::BeliefTierChange;
pub use gecko_engine::sandbox::RunControl;
pub use gecko_engine::sandbox::engine::FailureKind;
pub use gecko_engine::sandbox::wasm_executor::MAX_RUN_ARGS_LEN;
pub use gecko_engine::syncer::bundle::SyncResult;
pub use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Candidate, Message, Method, Tier, UndermineRef, Undermined,
    UnderminedList, WithdrawnKind,
};
pub use gecko_extension_api::{BeliefState, ClaimsBasis, ObservedCall, ProvenanceSource, shown};
pub use gecko_ledger::reads::{
    AddedBelief, AddedCause, AnomalyPage, AnomalyRow, AnomalyStatus, BeliefDiff, DIFF_CAP,
    RemovedBelief, RemovedCause, TimelineEvent, TimelinePage,
};
pub use gecko_ledger::reads::{
    AssumptionView, BeliefCardView, BeliefListRow, BeliefPage, BeliefRow, BlastDependent,
    BlastPreviewView, BlastTarget, Cited, CitedMessage, ContradictionView, DerivationEdge,
    DomainEdge, DomainEdgePlayer, EndingView, IntervalView, LinkedBelief, NodeKind, Origin,
    OriginLink, ProvNode, ProvenanceView, ReplacedView, RetrievalView, SurfacedView,
};
pub use gecko_ledger::reads::{
    ConceptStatus, RunBelief, RunConcept, RunContradiction, RunCounts, RunEnding, RunEpisode,
    RunFacts, RunPage, RunRestsOn, RunRetrieval, RunRow, RunView, RunWithdrawal, Section,
};
pub use gecko_ledger::reads::{ObservationPage, ObservationSummary, ObservationView};
pub use gecko_ledger::{EmbeddingRebuild, EmbeddingStatus};
pub use http::config::HttpMethod;
pub use observer::{BundleKind, NoopObserver, Observer, RuntimeEvent, RuntimeEventView};
pub use ops::audit::{
    AnomalyListOpts, AnomalyListOutcome, DEFAULT_AUDIT_PAGE, DiffOpts, DiffOutcome, MAX_AUDIT_PAGE,
    TimelineOpts, TimelineOutcome,
};
pub use ops::beliefs::{
    BeliefCard, BeliefListOpts, BeliefListOutcome, BlastRadiusPreview, DEFAULT_BELIEF_PAGE,
    DEFAULT_PROVENANCE_DEPTH, DEFAULT_PROVENANCE_NODES, MAX_BELIEF_PAGE, MAX_PROVENANCE_DEPTH,
    MAX_PROVENANCE_NODES, ProvenanceOpts, ProvenanceOutcome,
};
pub use ops::check::{CheckExit, CheckOutcome, CheckReport};
#[cfg(feature = "cyber")]
pub use ops::cyber::{
    BlindedOutcome, ClaimOpts, ClaimOutcome, CoverageGapsOutcome, DetectionOpts, DetectionOutcome,
    DetectionRow, DetectionsOutcome, DispositionOpts, DispositionOutcome, FindingsOpts,
    FindingsOutcome, FlowOutcome, MatrixOpts, MatrixOutcome, NeighborhoodOpts, NeighborhoodOutcome,
    PrecisionOpts, PrecisionOutcome, ProceduresOpts, ProceduresOutcome, PromoteClaimOpts,
    PromoteClaimOutcome, RecordFindingOpts, RecordFindingOutcome, ReportOpts, ReportOutcome,
    ReportsOpts, ReportsOutcome, ReviseDispositionOpts, ReviseDispositionOutcome,
    ReviseFindingOpts, ReviseFindingOutcome, SensorsOutcome, SourceRecommendationOutcome,
    StixCatalogOpts, StixCatalogOutcome, TelemetryMapOpts, TelemetryMapOutcome, ThreatOpts,
    ThreatOutcome, ThreatsOpts, ThreatsOutcome,
};
pub use ops::embeddings::{RebuildOpts, RebuildOutcome};
#[cfg(feature = "cyber")]
pub use ops::intel::{IntelSourcesOutcome, RemoveIntelOutcome, SyncIntelOutcome};
pub use ops::knowledge::{
    BundleInfo, BundleListOutcome, Citation, CitationTarget, ConceptDetail, ConceptDoc,
    ConceptLink, ConceptListOpts, ConceptListOutcome, ConceptRow, DEFAULT_CONCEPT_PAGE,
    MAX_CONCEPT_EDGES, MAX_CONCEPT_PAGE, MAX_LINKED_BELIEFS, SchemaOutcome, TrustTierFilter,
    Verification,
};
pub use ops::lifecycle::{
    DatabasesOutcome, DownReport, DownStatus, DropOutcome, InitOutcome, ModelFetchOutcome,
    ModelFetchStatus, SchemaInitOutcome, UpReport, UpStatus, bundle_name, init_config,
};
pub use ops::list_guards::MAX_LIST_FILTER_LEN;
pub use ops::memory::{
    AssertOpts, AssertOutcome, BeliefDraft, CandidateResult, ContestOpts, ContestOutcome, EndOpts,
    EndOutcome, EndedSuccessor, IngestOpts, IngestOutcome, NearDuplicateRow, ObserveOpts,
    ObserveOutcome, RelatedBelief, Replaced, RestsOnEdge, RestsOnOpts, RestsOnOutcome,
    RetractionView, SimilarBelief, WithdrawOpts, WithdrawOutcome,
};
pub use ops::observations::{
    DEFAULT_OBSERVATION_PAGE, MAX_OBSERVATION_PAGE, ObservationDetail, ObservationListOpts,
    ObservationListOutcome,
};
pub use ops::permissions::{PlaybookPermission, PlaybookPermissions};
#[doc(hidden)]
pub use ops::playbooks::NON_BLANK;
pub use ops::playbooks::{
    DEFAULT_PLAYBOOK_PAGE, MAX_PLAYBOOK_PAGE, PlaybookDetail, PlaybookLifecycle, PlaybookListOpts,
    PlaybookListOutcome, PlaybookSummary, PlaybookTimeout,
};
pub use ops::query::{
    ConceptValue, DEFAULT_QUERY_LIMIT, QueryOpts, QueryOutcome, QueryPayload, QueryStreamItem,
    QueryStreamSummary, TypeCategory,
};
pub use ops::recall::{MAX_RECALL_CHUNKS, RecallChunk, RecallOpts, RecallOutcome, RecallRanking};
pub use ops::run::{
    ExecutionFailure, ExecutionOutcome, PlaybookRunExit, RunOpts, RunOutcome, check_run_args,
    parse_run_args,
};
pub use ops::runs::{
    DEFAULT_RUN_PAGE, MAX_RUN_ID_LEN, MAX_RUN_PAGE, RunDetail, RunListOpts, RunListOutcome,
    valid_run_id,
};
pub use ops::session::{MEM_SESSION_SCRATCH_CAP, MemSession, Surface};
pub use ops::status::{BundleStatus, StatusOutcome};
pub use ops::sync::{
    PreparedOkfSync, STIX_DEFAULT_BUNDLE_NAME, SyncOkfOutcome, SyncSensorsOutcome, SyncStixOutcome,
};
pub use ops::sync_check::{CheckedConcept, SyncCheckOutcome};
pub use ops::watermark::Watermark;
pub use owner::decision::{ConnectionInfo, FolderInfo, PermissionReason};
pub use owner::source::OwnerFiles;
#[cfg(feature = "schema")]
pub use schema::{
    KebabActorClass, KebabAudience, KebabBeliefState, KebabCallOutcome, KebabMethod, KebabTier,
    KebabUndermined, KebabWithdrawnKind, kebab,
};

/// The activated extensions, in registration (schema-application) order.
pub(crate) type Extensions = Arc<[Box<dyn GeckoExtension>]>;

/// State every handle onto one runtime shares.
pub(crate) struct RuntimeInner {
    pub(crate) cfg: GeckoConfig,
    /// The server address: the connection's, else the `[typedb] endpoint`.
    pub(crate) address: String,
    /// The one TypeDB connection every operation shares, opened on first use.
    pub(crate) connection: Arc<SharedConnection>,
    /// Assembled on first use, so a command that needs no extension never fails on
    /// the `[extensions]` selection.
    pub(crate) extensions: OnceLock<Extensions>,
    /// The belief-edge registry the extensions' schemas declare, validated on the
    /// first run.
    belief_edges: OnceLock<gecko_ledger::BeliefEdgeRegistry>,
    /// The declared key of each domain-edge player role, collected on first use.
    key_hints: OnceLock<Vec<gecko_ledger::reads::KeyHint>>,
    #[cfg(test)]
    pub(crate) edge_checks: std::sync::atomic::AtomicUsize,
    /// What playbook runs share, each part built on first use.
    pub(crate) resources: ops::resources::RunResources,
    /// Extensions registered on the builder, by `[extensions] enabled` key, in
    /// registration order.
    pub(crate) custom_extensions: Vec<(String, builder::ExtensionFactory)>,
    /// Layers registered on the builder, in registration order.
    pub(crate) bridge_layers: Vec<builder::BridgeLayer>,
    /// Where the connections and folders playbooks may use are read from.
    pub(crate) owner_files: OwnerFiles,
    /// The port this process serves on, which no playbook reaches.
    pub(crate) own_port: Option<u16>,
    /// What last kept a connection or a folder from being used, by the scopes that a playbook
    /// declares of them, so that the log says it once.
    pub(crate) owned_problems:
        std::sync::Mutex<std::collections::BTreeMap<Vec<String>, Vec<String>>>,
    /// The key list cursors are sealed with, drawn on first use.
    cursor_seal: OnceLock<ops::cursor::CursorSeal>,
    /// Short-TTL positive cache of known database names to avoid redundant admin list RPCs.
    pub(crate) db_list_cache: cache::DatabaseListCache,
    /// Bounded, epoch-validated, single-flight cache of intelligence snapshots.
    #[cfg(feature = "cyber")]
    pub(crate) intel_cache: cache::IntelCache,
}

impl RuntimeInner {
    /// Evicts cached state associated with `database` after a local mutation or drop.
    pub(crate) fn invalidate_database_caches(&self, database: &str) {
        self.db_list_cache.invalidate_db(database);
        #[cfg(feature = "cyber")]
        self.intel_cache.invalidate_db(database);
    }

    /// Clears all in-process caches (e.g. on disconnect).
    pub(crate) fn clear_caches(&self) {
        self.db_list_cache.clear();
        #[cfg(feature = "cyber")]
        self.intel_cache.clear();
    }
    /// The seal for list cursors, keyed on first use.
    pub(crate) fn cursor_seal(&self) -> Result<&ops::cursor::CursorSeal, RuntimeError> {
        if let Some(seal) = self.cursor_seal.get() {
            return Ok(seal);
        }
        // Two first callers may each draw a key; the first one set is the one used.
        let _ = self.cursor_seal.set(ops::cursor::CursorSeal::new()?);
        self.cursor_seal
            .get()
            .ok_or_else(|| RuntimeError::Internal {
                message: "the cursor seal was not kept".to_string(),
                source: None,
            })
    }

    /// The declared key of each domain-edge player role that this build knows from
    /// code: cyber's edges when the `cyber` feature is compiled, and each registered
    /// extension's. Collected once, on first use, by calling each registered factory
    /// once, whether or not `[extensions] enabled` lists it; building a runtime calls
    /// none, and `[extensions] enabled` is never read.
    pub(crate) fn key_hints(&self) -> &[gecko_ledger::reads::KeyHint] {
        self.key_hints.get_or_init(|| {
            let mut hints = Vec::new();
            let mut push = |decls: &[gecko_extension_api::BeliefEdgeDecl]| {
                for d in decls {
                    hints.extend(d.roles.iter().map(|r| gecko_ledger::reads::KeyHint {
                        relation: d.relation.to_string(),
                        role: r.role.to_string(),
                        key: r.key.to_string(),
                    }));
                }
            };
            #[cfg(feature = "cyber")]
            push(&cyber_gecko::CYBER_BELIEF_EDGES);
            for (_, factory) in &self.custom_extensions {
                push(factory().belief_edges());
            }
            hints
        })
    }

    /// The activated extensions, assembled once from the config.
    pub(crate) fn extensions(&self) -> Result<Extensions, RuntimeError> {
        if let Some(built) = self.extensions.get() {
            return Ok(Arc::clone(built));
        }
        let built: Extensions =
            config::build_extensions(&self.cfg, &self.custom_extensions)?.into();
        Ok(Arc::clone(self.extensions.get_or_init(|| built)))
    }

    /// The belief-edge registry of the activated extensions, validated against the
    /// core schema on the first call; both are fixed for the runtime's life. A
    /// refused declaration is not kept, so every run reports it.
    pub(crate) fn belief_edges(&self) -> Result<gecko_ledger::BeliefEdgeRegistry, RuntimeError> {
        if let Some(edges) = self.belief_edges.get() {
            return Ok(edges.clone());
        }
        #[cfg(test)]
        self.edge_checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let edges =
            config::check_extension_schemas(gecko_engine::db::CORE_SCHEMA, &self.extensions()?)?;
        Ok(self.belief_edges.get_or_init(|| edges).clone())
    }

    /// A router onto `database` over this runtime's shared connection, which
    /// connects on the first request any router makes.
    pub(crate) fn router(&self, database: &str) -> TypeDbRouter {
        self.connection.router(database)
    }

    /// Marks an unreachable server as one `gecko up` starts when the run mode is
    /// orchestrated.
    pub(crate) fn with_mode(&self, err: RuntimeError) -> RuntimeError {
        err.with_typedb_mode(self.cfg.typedb.mode)
    }

    /// Classifies a database error from this runtime's server, `context` naming the
    /// failing operation, with the `gecko up` hint the run mode calls for.
    pub(crate) fn db_error(&self, err: DbError, context: Option<&str>) -> RuntimeError {
        self.with_mode(RuntimeError::from_db(err, &self.address, context))
    }

    /// Classifies an epistemic error from an operation on the caller's input in
    /// `database`, `context` naming the failing operation: a lost graph server is
    /// [`RuntimeError::TypeDbUnreachable`] with the run mode's hint; ids the caller
    /// cannot use are [`RuntimeError::InputNotFound`] and a belief that cannot be acted
    /// on is [`RuntimeError::InputRefused`], each on the ledger's field; any other
    /// refused input is [`RuntimeError::InvalidInput`] on the field its message names, or
    /// else on `input`; a write that
    /// kept losing to others is [`RuntimeError::LedgerContended`]; a schema mismatch is
    /// [`RuntimeError::SchemaMissing`]; and anything else is a storage error.
    pub(crate) fn epistemic_error(
        &self,
        err: gecko_extension_api::EpistemicError,
        database: &str,
        context: Option<&str>,
    ) -> RuntimeError {
        use gecko_extension_api::EpistemicError as E;
        let worded = |message: String| match context {
            Some(context) => format!("{context}: {message}"),
            None => message,
        };
        match err {
            E::SchemaMismatch { label, message } => {
                schema_missing(database, label, &message, context)
            }
            E::Unreachable(message) => self.db_error(DbError::Unreachable(message), context),
            E::InvalidInput(message) => RuntimeError::InvalidInput {
                field: named_field(&message).unwrap_or("input").to_string(),
                message: worded(message),
            },
            E::NotFound {
                field,
                resource,
                ids,
                message,
            } => RuntimeError::InputNotFound {
                field,
                resource,
                ids,
                message: worded(message),
            },
            E::Refused {
                field,
                message,
                ended,
            } => RuntimeError::InputRefused {
                field,
                message: worded(message),
                ended,
            },
            E::EntrenchmentViolation(message) => RuntimeError::EntrenchmentViolation {
                message: worded(message),
            },
            E::Contended(message) => RuntimeError::LedgerContended {
                message: worded(message),
            },
            other => match context {
                Some(context) => RuntimeError::storage(context, other),
                None => crate::ops::storage_error(other),
            },
        }
    }

    /// Classifies an epistemic error from a graph read the runtime makes in
    /// `database`, such as the knowledge watermark, `context`
    /// naming it: a lost graph server is [`RuntimeError::TypeDbUnreachable`], a
    /// schema mismatch is [`RuntimeError::SchemaMissing`], and anything else, a
    /// refused query included, is a storage error, never the caller's input.
    pub(crate) fn graph_error(
        &self,
        err: gecko_extension_api::EpistemicError,
        database: &str,
        context: &str,
    ) -> RuntimeError {
        match err {
            gecko_extension_api::EpistemicError::SchemaMismatch { label, message } => {
                schema_missing(database, label, &message, Some(context))
            }
            gecko_extension_api::EpistemicError::Unreachable(message) => {
                self.db_error(DbError::Unreachable(message), Some(context))
            }
            other => RuntimeError::storage(context, other),
        }
    }

    /// Classifies an error from a view of `database` that the caller's `id`, or filters,
    /// chose: an item the reader cannot open is [`RuntimeError::NotFound`], the same whether
    /// it is hidden or missing; a filter the view refuses by name is
    /// [`RuntimeError::InvalidInput`]; and anything else is as
    /// [`graph_error`](Self::graph_error) says.
    pub(crate) fn view_error(
        &self,
        err: gecko_extension_api::EpistemicError,
        database: &str,
        context: &str,
    ) -> RuntimeError {
        use gecko_extension_api::EpistemicError as E;
        match err {
            E::NotFound { resource, ids, .. } => {
                let id = ids.first().to_string();
                RuntimeError::NotFound {
                    resource: resource.to_string(),
                    message: format!("{resource} `{id}` not found"),
                    id,
                }
            }
            E::InvalidInput(message) if named_field(&message).is_some() => {
                self.epistemic_error(E::InvalidInput(message), database, None)
            }
            other => self.graph_error(other, database, context),
        }
    }

    /// The result of a run that `store` served: a recorded lost server, whatever
    /// the run returned, and otherwise the run's own result, a pipeline failure
    /// classified.
    pub(crate) fn settle_run<T>(
        &self,
        store: &gecko_engine::db::RouterGraphStore,
        executed: Result<T, gecko_engine::pipeline::PipelineError>,
        concept_id: &str,
        run_id: &str,
    ) -> Result<T, RuntimeError> {
        use gecko_engine::pipeline::PipelineError;
        if let Some(lost) = self.lost_server(store, concept_id, run_id) {
            return Err(lost);
        }
        executed.map_err(|e| match e {
            PipelineError::Db(e) => {
                self.db_error(e, Some("Pipeline execution failed: Database error"))
            }
            other @ PipelineError::ExecutionFailed(_) => {
                RuntimeError::internal("Pipeline execution failed", other)
            }
        })
    }

    /// The error of a run whose graph store lost the server, naming the concept
    /// and the run; `None` when it never lost it. The loss is taken, so a second
    /// call returns `None`.
    pub(crate) fn lost_server(
        &self,
        store: &gecko_engine::db::RouterGraphStore,
        concept_id: &str,
        run_id: &str,
    ) -> Option<RuntimeError> {
        let lost = store.take_unreachable()?;
        Some(self.db_error(lost, Some(&format!("running {concept_id} (run {run_id})"))))
    }

    /// The error of a failed request on a transaction `db` began (a query or its
    /// answer stream): a connection failure is classified as one, and a lost
    /// server makes `db` discard the shared connection; anything else is
    /// `otherwise`.
    pub(crate) fn request_error(
        &self,
        db: &TypeDbRouter,
        context: Option<&str>,
        err: typedb_driver::Error,
        otherwise: impl FnOnce(typedb_driver::Error) -> RuntimeError,
    ) -> RuntimeError {
        match db.connection_failure(&err) {
            Some(failure) => self.db_error(failure, context),
            None => otherwise(err),
        }
    }

    /// [`request_error`](Self::request_error) for an answer stream: anything but
    /// a connection failure is a query error worded `context: cause`.
    pub(crate) fn stream_error(
        &self,
        db: &TypeDbRouter,
        context: &str,
        err: typedb_driver::Error,
    ) -> RuntimeError {
        self.request_error(db, Some(context), err, |e| {
            ops::query::stream_error(context, e)
        })
    }
}

/// Whether this build has the cyber extension and `cfg` enables it.
fn cyber_selected(cfg: &GeckoConfig) -> bool {
    cfg!(feature = "cyber") && cfg.extensions.enabled.iter().any(|e| e == "cyber")
}

/// A handle onto one GECKO configuration and TypeDB server. Cloning it is cheap.
/// Construction does no I/O, opens no connection and assembles no extension.
#[derive(Clone)]
pub struct GeckoRuntime {
    pub(crate) inner: Arc<RuntimeInner>,
    pub(crate) observer: Arc<dyn Observer>,
}

impl GeckoRuntime {
    /// Embeds with `embedder` instead of the one `[semantic_index] embedder` names. False,
    /// changing nothing, once that one is built.
    #[doc(hidden)]
    pub fn set_embedder(&self, embedder: Arc<dyn gecko_extension_api::Embedder>) -> bool {
        self.inner.resources.set_embedder(embedder)
    }

    /// A runtime over `cfg` reaching the server through `conn`, reporting to a
    /// [`NoopObserver`], with only the extensions compiled into this crate.
    pub fn new(cfg: GeckoConfig, conn: ConnectionOpts) -> Self {
        Self::builder(cfg, conn).build()
    }

    /// A builder for a runtime over `cfg` that registers extensions and host-bridge
    /// layers from outside this crate.
    pub fn builder(cfg: GeckoConfig, conn: ConnectionOpts) -> GeckoRuntimeBuilder {
        GeckoRuntimeBuilder::new(cfg, conn)
    }

    pub(crate) fn assemble(
        cfg: GeckoConfig,
        conn: ConnectionOpts,
        custom_extensions: Vec<(String, builder::ExtensionFactory)>,
        bridge_layers: Vec<builder::BridgeLayer>,
        owner_files: OwnerFiles,
        own_port: Option<u16>,
    ) -> Self {
        let ConnectionOpts {
            address,
            username,
            password,
            tls,
        } = conn;
        let address = address.unwrap_or_else(|| cfg.typedb.endpoint.clone());
        let connection = Arc::new(SharedConnection::new(DbConfig {
            address: address.clone(),
            database: String::new(),
            username,
            password,
            tls,
        }));
        let resources = ops::resources::RunResources::new(&cfg);
        GeckoRuntime {
            inner: Arc::new(RuntimeInner {
                cfg,
                address,
                connection,
                extensions: OnceLock::new(),
                belief_edges: OnceLock::new(),
                key_hints: OnceLock::new(),
                #[cfg(test)]
                edge_checks: Default::default(),
                resources,
                custom_extensions,
                bridge_layers,
                owner_files,
                own_port,
                owned_problems: Default::default(),
                cursor_seal: OnceLock::new(),
                db_list_cache: cache::DatabaseListCache::new(std::time::Duration::from_secs(2)),
                #[cfg(feature = "cyber")]
                intel_cache: cache::IntelCache::default_bounded(),
            }),
            observer: Arc::new(NoopObserver),
        }
    }

    /// This runtime reporting to `observer` instead.
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> Self {
        GeckoRuntime {
            inner: Arc::clone(&self.inner),
            observer,
        }
    }

    /// The configuration the runtime was built with.
    pub fn config(&self) -> &GeckoConfig {
        &self.inner.cfg
    }

    /// Whether this build has the cyber extension and the config enables it. Reads
    /// the config only: it assembles no extension and opens no connection.
    pub fn cyber_enabled(&self) -> bool {
        cyber_selected(&self.inner.cfg)
    }

    /// The TypeDB server address in use.
    pub fn effective_address(&self) -> &str {
        &self.inner.address
    }

    /// Whether the runtime holds an open TypeDB connection. Operations share one
    /// connection, opened by the first that needs the server; a failed connect is
    /// not kept.
    pub fn is_connected(&self) -> bool {
        self.inner.connection.is_connected()
    }

    /// Discards the runtime's TypeDB connection, so the next operation reconnects;
    /// operations in flight finish on the connection they hold. An operation that
    /// finds the server unreachable discards it too, and so does `down`, or `up`
    /// when it starts a server.
    pub fn disconnect(&self) {
        self.inner.clear_caches();
        self.inner.connection.disconnect();
    }

    /// A handle onto the database `name`, reporting to this runtime's observer and
    /// acting as the configured `[identity] actor`.
    pub fn database(&self, name: impl Into<String>) -> Database {
        Database {
            inner: Arc::clone(&self.inner),
            name: name.into(),
            actor: self.inner.cfg.identity.actor.clone(),
            observer: Arc::clone(&self.observer),
        }
    }
}

/// A handle onto one database of a [`GeckoRuntime`]. Cloning it is cheap.
#[derive(Clone)]
pub struct Database {
    pub(crate) inner: Arc<RuntimeInner>,
    pub(crate) name: String,
    /// The actor this handle's runs are stamped with.
    pub(crate) actor: ActorName,
    pub(crate) observer: Arc<dyn Observer>,
}

impl Database {
    /// Whether this build has the cyber extension and the config enables it. Reads
    /// the config only: it assembles no extension and opens no connection.
    pub fn cyber_enabled(&self) -> bool {
        cyber_selected(&self.inner.cfg)
    }

    /// The database name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The actor this handle's runs are stamped with.
    pub fn actor(&self) -> &ActorName {
        &self.actor
    }

    /// This handle acting as `actor` instead; the configuration is unchanged.
    ///
    /// The actor is never fed from unauthenticated client input, such as a raw
    /// HTTP header. The local CLI, MCP and HTTP servers keep `[identity] actor` for
    /// writes; a host that passes another actor authenticates the caller first, or
    /// limits the handle to read-only inspection.
    pub fn with_actor(&self, actor: ActorName) -> Self {
        Database {
            actor,
            ..self.clone()
        }
    }

    /// This handle reporting to `observer` instead.
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> Self {
        Database {
            observer,
            ..self.clone()
        }
    }
}

/// How to reach a TypeDB server.
#[derive(Clone)]
pub struct ConnectionOpts {
    /// The server address; `None` defers to the `[typedb] endpoint` in `gecko.toml`.
    pub address: Option<String>,
    pub username: String,
    pub password: String,
    pub tls: TlsMode,
}

impl fmt::Debug for ConnectionOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionOpts")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls", &self.tls)
            .finish()
    }
}

/// The field a refusal worded `field: why` names.
fn named_field(message: &str) -> Option<&str> {
    let (field, _) = message.split_once(": ")?;
    let is_name = |c: char| c.is_ascii_lowercase() || c == '_' || c == '.';
    (!field.is_empty() && field.chars().all(is_name)).then_some(field)
}

/// The entity type of the ledger's head.
const LEDGER_HEAD: &str = "ledger-head";

/// The error for a `database` with no ledger, from a caller that cannot tell a new one from
/// one that holds the memory of an earlier version.
pub(crate) fn ledger_missing(database: &str, context: Option<&str>) -> RuntimeError {
    let message = format!(
        "database `{database}` holds no memory ledger; run `gecko schema-init --database \
         {database}` if it is new; if it holds the memory of an earlier version, it stays as it \
         is: move its memory into a new database with `gecko-ledger-import`"
    );
    RuntimeError::SchemaMissing {
        database: database.to_string(),
        label: Some(LEDGER_HEAD.to_string()),
        earlier_memory: false,
        message: match context {
            Some(context) => format!("{context}: {message}"),
            None => message,
        },
    }
}

/// The refusal to apply a schema over the memory of an earlier version, which `database` holds.
pub(crate) fn earlier_memory_kept(database: &str) -> RuntimeError {
    RuntimeError::SchemaMissing {
        database: database.to_string(),
        label: Some(LEDGER_HEAD.to_string()),
        earlier_memory: true,
        message: format!(
            "database `{database}` holds the memory of an earlier version, and nothing was \
             applied to it; move its memory into a new database with `gecko-ledger-import`"
        ),
    }
}

/// The error for `database`'s schema not matching what `context` needed, naming
/// the mismatch the graph reported and the remedy.
fn schema_missing(
    database: &str,
    label: Option<String>,
    mismatch: &str,
    context: Option<&str>,
) -> RuntimeError {
    if label.as_deref() == Some(LEDGER_HEAD) {
        return ledger_missing(database, context);
    }
    let message = format!(
        "the schema of database `{database}` does not match this operation ({mismatch}); \
         run `gecko schema-init --database {database}` with the operation's extensions enabled"
    );
    RuntimeError::SchemaMissing {
        database: database.to_string(),
        label,
        earlier_memory: false,
        message: match context {
            Some(context) => format!("{context}: {message}"),
            None => message,
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::ExtSel;

    /// Connection settings onto `address` with the test server's credentials.
    pub(crate) fn conn_at(address: &str) -> ConnectionOpts {
        ConnectionOpts {
            address: Some(address.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        }
    }

    /// A runtime over `cfg` that connects to `address`.
    pub(crate) fn runtime_at(address: &str, cfg: GeckoConfig) -> GeckoRuntime {
        GeckoRuntime::new(cfg, conn_at(address))
    }

    fn actor(name: &str) -> ActorName {
        ActorName::try_from(name.to_string()).unwrap()
    }

    #[test]
    fn cyber_enabled_reads_the_config_only() {
        let with = |enabled: &[&str]| GeckoConfig {
            extensions: ExtSel {
                enabled: enabled.iter().map(|e| e.to_string()).collect(),
            },
            ..GeckoConfig::default()
        };
        let rt = runtime_at("127.0.0.1:1", with(&["cyber", "nope"]));
        assert_eq!(rt.database("d").cyber_enabled(), cfg!(feature = "cyber"));
        assert_eq!(rt.cyber_enabled(), cfg!(feature = "cyber"));
        assert!(rt.inner.extensions.get().is_none(), "nothing assembled");
        assert!(rt.inner.resources.is_untouched(), "nothing connected");
        let rt = runtime_at("127.0.0.1:1", with(&[]));
        assert!(!rt.database("d").cyber_enabled());
        assert!(!rt.cyber_enabled());
    }

    #[test]
    fn database_with_actor_overrides_handle_actor_without_mutating_config() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        assert_eq!(rt.database("d").actor().as_str(), "system");
        let scoped = rt.database("d").with_actor(actor("human:tester"));
        assert_eq!(scoped.actor().as_str(), "human:tester");
        assert_eq!(scoped.name(), "d");
        assert_eq!(rt.config().identity.actor.as_str(), "system");
        assert_eq!(rt.database("d").actor().as_str(), "system");
    }

    #[test]
    fn with_observer_and_with_actor_keep_each_other() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let observer: Arc<dyn Observer> = Arc::new(NoopObserver);
        let db = rt
            .database("d")
            .with_actor(actor("human:tester"))
            .with_observer(Arc::clone(&observer));
        assert_eq!(db.actor().as_str(), "human:tester");
        let db = rt
            .database("d")
            .with_observer(Arc::clone(&observer))
            .with_actor(actor("human:tester"));
        assert!(Arc::ptr_eq(&db.observer, &observer));
    }

    /// catches: a session that acts as another surface, or as nobody in particular. The
    /// class is the surface's whatever the handle was made of.
    #[test]
    fn a_session_has_the_class_of_its_surface() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        for (surface, class) in [
            (Surface::Cli, ActorClass::Human),
            (Surface::Http, ActorClass::Human),
            (Surface::Mcp, ActorClass::Agent),
        ] {
            let db = rt.database("d").with_actor(actor("human:tester"));
            let session = db.mem_session(surface);
            assert_eq!(session.class(), class, "{surface:?}");
            let ctx = session.context(ProvenanceSource::Manual);
            assert_eq!(ctx.class, class, "{surface:?}");
            assert_eq!(ctx.actor.as_str(), "human:tester");
            assert_eq!(ctx.run_id, session.run_id());
        }
    }

    #[test]
    fn lazy_extensions_not_built_at_new_and_cached_in_once_cell() {
        let bad = GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["no-such-extension".into()],
            },
            ..GeckoConfig::default()
        };
        // Construction assembles nothing, so a bad selection is no error yet.
        let rt = runtime_at("127.0.0.1:1", bad);
        let err = rt
            .inner
            .extensions()
            .err()
            .expect("an unknown extension is refused");
        assert!(
            matches!(err, RuntimeError::Config { field: Some(ref f), .. } if f == "extensions.enabled"),
            "{err}"
        );

        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        assert!(rt.inner.extensions.get().is_none(), "nothing built at new");
        let first = rt.inner.extensions().unwrap();
        let again = rt.inner.extensions().unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        let db = rt.database("d");
        assert!(Arc::ptr_eq(&first, &db.inner.extensions().unwrap()));
        assert_eq!(first[0].name(), "mem");
    }

    /// Regression test: the server operations and the read-only database
    /// operations assemble no extension, so a bad `[extensions] enabled` never
    /// fails them. Port 1 is unreachable, so each one fails on connect (or returns
    /// before any network I/O) instead.
    #[tokio::test]
    async fn server_and_read_ops_never_assemble_extensions() {
        let bad = || GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["no-such".into()],
            },
            ..GeckoConfig::default()
        };
        fn assert_no_extension_error<T>(op: &str, result: Result<T, RuntimeError>) {
            if let Err(RuntimeError::Config { field, message, .. }) = &result {
                panic!("{op} assembled extensions: {field:?}: {message}");
            }
        }

        let rt = runtime_at("127.0.0.1:1", bad());
        assert_no_extension_error("databases", rt.databases().await);
        assert_no_extension_error("drop_database", rt.drop_database("x").await);
        let db = rt.database("x");
        assert_no_extension_error("status", db.status().await);
        assert_no_extension_error(
            "playbook_list",
            db.playbook_list(crate::PlaybookListOpts::default()).await,
        );
        assert_no_extension_error("playbook", db.playbook("x").await);
        assert_no_extension_error("bundles", db.bundles().await);
        assert_no_extension_error("schema_text", db.schema_text().await);
        assert_no_extension_error(
            "concept_list",
            db.concept_list(crate::ConceptListOpts::default()).await,
        );
        assert_no_extension_error("concept", db.concept("x").await);
        assert_no_extension_error("run_list", db.run_list(crate::RunListOpts::default()).await);
        assert_no_extension_error("run_detail", db.run_detail("x").await);
        assert_no_extension_error(
            "memory_timeline",
            db.memory_timeline(crate::TimelineOpts::default()).await,
        );
        assert_no_extension_error(
            "memory_diff",
            db.memory_diff(crate::DiffOpts {
                from: chrono::Utc::now() - chrono::Duration::hours(1),
                to: chrono::Utc::now(),
                as_of: None,
            })
            .await,
        );
        assert_no_extension_error(
            "anomaly_list",
            db.anomaly_list(crate::AnomalyListOpts::default()).await,
        );
        assert_no_extension_error(
            "query",
            db.query("match $x isa entity;", crate::QueryOpts::default())
                .await,
        );
        assert_no_extension_error(
            "recall",
            db.recall(
                Surface::Http,
                crate::RecallOpts {
                    text: None,
                    as_of: Some(chrono::Utc::now()),
                    known_at: None,
                    max_chunks: None,
                    min_tier: None,
                    edge_kind: None,
                    exclude_contested: false,
                    source: crate::ProvenanceSource::Manual,
                },
            )
            .await,
        );
        assert_no_extension_error("watermark", db.watermark().await);
        let session = db.mem_session(Surface::Http);
        let manual = || crate::ProvenanceSource::Manual;
        assert_no_extension_error(
            "observe",
            session
                .observe(crate::ObserveOpts {
                    text: "t".into(),
                    event_time: None,
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error(
            "ingest",
            session
                .ingest(crate::IngestOpts {
                    messages: vec![crate::Message {
                        text: "t".into(),
                        ..Default::default()
                    }],
                    candidates: vec![crate::Candidate {
                        text: "t".into(),
                        from: vec![0],
                        confidence: None,
                    }],
                    visibility: None,
                    source: manual(),
                })
                .await,
        );
        let draft = || crate::BeliefDraft {
            text: "t".into(),
            method: Some(Method::LlmSynthesis),
            ..Default::default()
        };
        assert_no_extension_error(
            "assert",
            session
                .assert(crate::AssertOpts {
                    draft: draft(),
                    proceed: false,
                    replaces: None,
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error(
            "end",
            session
                .end(crate::EndOpts {
                    id: "o".into(),
                    reason: None,
                    effective_at: None,
                    successor: Some(draft()),
                    same_claim: false,
                    max_entrenchment: None,
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error(
            "contest",
            session
                .contest(crate::ContestOpts {
                    claims: vec!["a".into(), "b".into()],
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error(
            "withdraw",
            session
                .withdraw(crate::WithdrawOpts {
                    id: "a".into(),
                    reason: None,
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error(
            "check",
            session
                .check("unit", manual(), std::future::pending())
                .await,
        );
        assert_no_extension_error(
            "observation_list",
            db.observation_list(Default::default()).await,
        );
        assert_no_extension_error("observation", db.observation("mem/obs/x").await);
        assert_no_extension_error(
            "rests_on",
            session
                .rests_on(crate::RestsOnOpts {
                    resting: "a".into(),
                    assumptions: vec!["b".into()],
                    source: manual(),
                })
                .await,
        );
        assert_no_extension_error("belief_list", db.belief_list(Default::default()).await);
        assert_no_extension_error("belief_card", db.belief_card("mem/bel/x").await);
        assert_no_extension_error(
            "provenance",
            db.provenance(crate::ProvenanceOpts {
                id: "mem/bel/x".into(),
                max_depth: None,
                max_nodes: None,
            })
            .await,
        );
        assert_no_extension_error(
            "blast_radius_preview",
            db.blast_radius_preview("mem/bel/x").await,
        );
        assert_no_extension_error(
            "model_fetch",
            rt.model_fetch(Some("BAAI/bge@<revision>"), None).await,
        );
        assert!(rt.inner.extensions.get().is_none());
        assert!(rt.inner.resources.is_untouched(), "no run resource built");

        let mut compose = bad();
        compose.typedb.mode = crate::config::TypedbMode::Compose;
        let rt = runtime_at("127.0.0.1:1", compose);
        assert_no_extension_error("up", rt.up().await);
        assert_no_extension_error("down", rt.down().await);
        assert!(rt.inner.extensions.get().is_none());
        assert!(rt.inner.resources.is_untouched(), "no run resource built");
    }

    /// A failed connect leaves no connection behind: each operation tries again and
    /// reports its own failure.
    #[tokio::test]
    async fn a_failed_connect_is_retried_by_the_next_operation() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        for _ in 0..2 {
            let err = rt.databases().await.unwrap_err();
            assert!(
                matches!(err, RuntimeError::TypeDbUnreachable { .. }),
                "{err}"
            );
            assert!(!rt.is_connected());
        }
        let db = rt.database("d");
        assert!(Arc::ptr_eq(&rt.inner.connection, &db.inner.connection));
    }

    #[test]
    fn effective_address_prefers_the_connection_over_the_config() {
        let rt = runtime_at("db.example:1729", GeckoConfig::default());
        assert_eq!(rt.effective_address(), "db.example:1729");
        let rt = GeckoRuntime::new(
            GeckoConfig::default(),
            ConnectionOpts {
                address: None,
                username: "admin".into(),
                password: "password".into(),
                tls: TlsMode::Disabled,
            },
        );
        assert_eq!(rt.effective_address(), "localhost:1729");
        assert_eq!(rt.database("x").name(), "x");
    }

    #[test]
    fn connection_opts_debug_redacts_password() {
        let opts = ConnectionOpts {
            address: Some("localhost:1729".into()),
            username: "admin".into(),
            password: "hunter2-secret".into(),
            tls: TlsMode::Disabled,
        };
        let shown = format!("{opts:?}");
        assert!(!shown.contains("hunter2-secret"), "{shown}");
        assert!(shown.contains("[REDACTED]"), "{shown}");
        assert!(shown.contains("admin") && shown.contains("localhost:1729"));
    }

    #[test]
    fn an_unreachable_epistemic_error_is_typedb_unreachable() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.inner.epistemic_error(
            gecko_extension_api::EpistemicError::Unreachable("refused".into()),
            "d",
            Some("reading the knowledge watermark"),
        );
        let RuntimeError::TypeDbUnreachable {
            orchestrated_hint, ..
        } = &err
        else {
            panic!("expected TypeDbUnreachable, got {err:?}");
        };
        assert!(orchestrated_hint, "the default mode is orchestrated");
        let message = err.to_string();
        assert!(
            message.contains("TypeDB connection error: refused"),
            "{message}"
        );
        assert_eq!(
            message.matches("TypeDB connection error").count(),
            1,
            "{message}"
        );
        assert!(
            message.contains("reading the knowledge watermark"),
            "{message}"
        );
        assert_eq!(
            err.to_envelope().code,
            crate::error::ErrorCode::TypedbUnreachable
        );
    }

    #[test]
    fn other_epistemic_errors_stay_storage() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.inner.epistemic_error(
            gecko_extension_api::EpistemicError::Storage("x".into()),
            "d",
            None,
        );
        assert!(matches!(err, RuntimeError::Storage { .. }), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_store_that_lost_the_server_reports_it_with_the_run() {
        use gecko_extension_api::GraphReader;
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let store = gecko_engine::db::RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            rt.inner.router("d"),
        )));
        assert!(rt.inner.lost_server(&store, "playbooks/x", "r1").is_none());
        store
            .read("match entity $t; fetch { \"t\": $t };", &[], &[])
            .await
            .expect_err("nothing listens");
        let err = rt
            .inner
            .lost_server(&store, "playbooks/x", "r1")
            .expect("the loss is reported");
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err:?}"
        );
        let message = err.to_string();
        assert!(
            message.contains("playbooks/x") && message.contains("r1"),
            "{message}"
        );
        assert!(rt.inner.lost_server(&store, "playbooks/x", "r1").is_none());
    }

    /// An `InvalidInput` from the epistemic layer is a refused input, not a storage
    /// fault.
    #[test]
    fn an_epistemic_invalid_input_is_invalid_input() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.inner.epistemic_error(
            gecko_extension_api::EpistemicError::InvalidInput("bad".into()),
            "d",
            None,
        );
        assert_eq!(err.to_envelope().code, ErrorCode::InvalidInput, "{err:?}");
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, message } if field == "input" && message == "bad"),
            "{err:?}"
        );
        let err = rt.inner.epistemic_error(
            gecko_extension_api::EpistemicError::InvalidInput("bad".into()),
            "d",
            Some("recalling"),
        );
        assert!(
            matches!(&err, RuntimeError::InvalidInput { message, .. } if message == "recalling: bad"),
            "the operation's context is kept: {err:?}"
        );
    }

    /// catches: a refusal that names its field answered on `input`, and prose that has a
    /// colon taken for a field.
    #[test]
    fn a_refusal_that_names_its_field_keeps_it() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        for (message, field) in [
            (
                "successor.valid_from: it starts too early",
                "successor.valid_from",
            ),
            ("edge_kind: `x` is no relation", "edge_kind"),
            ("not a time: noon", "input"),
            (": nothing", "input"),
        ] {
            let refused = || gecko_extension_api::EpistemicError::InvalidInput(message.into());
            let write = rt.inner.epistemic_error(refused(), "d", Some("ending"));
            assert!(
                matches!(&write, RuntimeError::InvalidInput { field: f, .. } if f == field),
                "{write:?}"
            );
            // A view that refuses something it does not name was asked wrongly by GECKO.
            let view = rt.inner.view_error(refused(), "d", "listing").to_envelope();
            let code = if field == "input" {
                ErrorCode::StorageError
            } else {
                ErrorCode::InvalidInput
            };
            assert_eq!(view.code, code, "{message}");
        }
    }

    /// catches: a database without a ledger told only to run schema-init, which an old one
    /// refuses in turn.
    #[test]
    fn a_missing_ledger_names_both_ways_to_one() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let headless = gecko_extension_api::EpistemicError::SchemaMismatch {
            label: Some("ledger-head".into()),
            message: "no head".into(),
        };
        let env = rt
            .inner
            .graph_error(headless, "d", "reading x")
            .to_envelope();
        assert_eq!(env.code, ErrorCode::SchemaMissing);
        assert!(env.message.starts_with("reading x: "), "{}", env.message);
        for way in ["`gecko schema-init --database d`", "`gecko-ledger-import`"] {
            assert!(env.message.contains(way), "{}", env.message);
        }
        assert_eq!(
            env.details,
            Some(serde_json::json!({"database": "d", "label": "ledger-head"}))
        );
    }

    /// An invariant-7 refusal from the epistemic layer keeps its own code.
    #[test]
    fn epistemic_entrenchment_maps_to_its_code() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.inner.epistemic_error(
            gecko_extension_api::EpistemicError::EntrenchmentViolation("too weak".into()),
            "d",
            Some("superseding"),
        );
        assert_eq!(
            err.to_envelope().code,
            ErrorCode::EntrenchmentViolation,
            "{err:?}"
        );
        assert_eq!(err.to_string(), "superseding: too weak");
    }

    /// catches: a write the caller may simply repeat reported as a broken store.
    #[test]
    fn a_contended_write_is_a_retryable_conflict() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let env = rt
            .inner
            .epistemic_error(
                gecko_extension_api::EpistemicError::Contended("try again".into()),
                "d",
                Some("deriving"),
            )
            .to_envelope();
        assert_eq!(env.code, ErrorCode::LedgerContended);
        assert_eq!(serde_json::to_value(env.code).unwrap(), "LEDGER_CONTENDED");
        assert_eq!(env.message, "deriving: try again");
    }

    /// A schema mismatch is `SCHEMA_MISSING` on the caller's path and the runtime's
    /// own reads alike, naming the database, the label and the remedy.
    #[test]
    fn a_schema_mismatch_is_schema_missing_on_both_paths() {
        use gecko_extension_api::EpistemicError;
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let mismatch = |label: Option<&str>| EpistemicError::SchemaMismatch {
            label: label.map(str::to_string),
            message: "[INF2] Type label 'attack-pattern' not found.".into(),
        };
        for err in [
            rt.inner
                .epistemic_error(mismatch(Some("attack-pattern")), "d", Some("reading x")),
            rt.inner
                .graph_error(mismatch(Some("attack-pattern")), "d", "reading x"),
        ] {
            let env = err.to_envelope();
            assert_eq!(env.code, ErrorCode::SchemaMissing, "{err:?}");
            assert_eq!(env.code.http_status(), 409);
            assert!(env.message.starts_with("reading x: "), "{}", env.message);
            assert!(
                env.message.contains("gecko schema-init --database d"),
                "{}",
                env.message
            );
            assert!(env.message.contains("[INF2]"), "{}", env.message);
            assert_eq!(
                env.details,
                Some(serde_json::json!({"database": "d", "label": "attack-pattern"}))
            );
        }
        let env = rt
            .inner
            .epistemic_error(mismatch(None), "d", None)
            .to_envelope();
        assert_eq!(env.code, ErrorCode::SchemaMissing);
        assert_eq!(env.details, Some(serde_json::json!({"database": "d"})));
    }

    /// catches: a typed refusal flattened on its way out, or a read blamed on the caller.
    #[test]
    fn an_epistemic_refusal_keeps_its_field_and_context() {
        use gecko_extension_api::{EndedBelief, EndedState, EpistemicError, MemId, MissingIds};
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let missing = || EpistemicError::NotFound {
            field: "evidence",
            resource: "memory-item",
            ids: MissingIds::one(MemId::new("x")),
            message: "no memory item".into(),
        };
        let env = rt
            .inner
            .epistemic_error(missing(), "d", Some("deriving"))
            .to_envelope();
        assert_eq!(env.code, ErrorCode::NotFound);
        assert_eq!(env.field.as_deref(), Some("evidence"));
        assert_eq!(env.message, "deriving: no memory item");
        assert_eq!(
            env.details,
            Some(serde_json::json!({"resource": "memory-item", "id": "x", "ids": ["x"]}))
        );

        let refused = EpistemicError::Refused {
            field: "id",
            message: "it was retracted".into(),
            ended: Some(Box::new(EndedBelief {
                id: MemId::new("x"),
                state: EndedState::Retracted,
                edge: Some(gecko_extension_api::EdgeId("e".into())),
                effective_at: None,
            })),
        };
        let env = rt
            .inner
            .epistemic_error(refused, "d", Some("retracting"))
            .to_envelope();
        assert_eq!(env.code, ErrorCode::InvalidInput);
        assert_eq!(env.field.as_deref(), Some("id"));
        assert_eq!(env.message, "retracting: it was retracted");
        assert_eq!(
            env.details,
            Some(serde_json::json!({"id": "x", "state": "retracted", "edge_id": "e"}))
        );

        let read = rt.inner.graph_error(missing(), "d", "reading");
        assert_eq!(read.to_envelope().code, ErrorCode::StorageError);
    }

    /// A graph read the runtime makes for itself is never the caller's input: an
    /// `InvalidInput` from it is a storage error with its context.
    #[test]
    fn an_internal_read_refusal_is_a_storage_error() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.inner.graph_error(
            gecko_extension_api::EpistemicError::InvalidInput("not a fetch".into()),
            "d",
            "reading the knowledge watermark",
        );
        assert_eq!(err.to_envelope().code, ErrorCode::StorageError, "{err:?}");
        assert!(
            err.to_string().contains("reading the knowledge watermark"),
            "{err}"
        );
        let lost = rt.inner.graph_error(
            gecko_extension_api::EpistemicError::Unreachable("gone".into()),
            "d",
            "reading the knowledge watermark",
        );
        assert_eq!(lost.to_envelope().code, ErrorCode::TypedbUnreachable);
    }

    /// A store over this runtime that recorded a lost server.
    async fn store_that_lost_the_server(rt: &GeckoRuntime) -> gecko_engine::db::RouterGraphStore {
        use gecko_extension_api::GraphReader;
        let store = gecko_engine::db::RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            rt.inner.router("d"),
        )));
        store
            .read("match entity $t; fetch { \"t\": $t };", &[], &[])
            .await
            .expect_err("nothing listens");
        store
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_server_outweighs_whatever_the_run_returned() {
        use gecko_engine::pipeline::PipelineError;
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        for executed in [
            Ok("succeeded"),
            Err(PipelineError::ExecutionFailed("trapped".into())),
        ] {
            let store = store_that_lost_the_server(&rt).await;
            let err = rt
                .inner
                .settle_run(&store, executed, "playbooks/x", "r1")
                .expect_err("the loss is the run's result");
            assert!(
                matches!(err, RuntimeError::TypeDbUnreachable { .. }),
                "{err:?}"
            );
            assert!(err.to_string().contains("playbooks/x"), "{err}");
        }

        let quiet = gecko_engine::db::RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            rt.inner.router("d"),
        )));
        let kept = rt
            .inner
            .settle_run(&quiet, Ok("succeeded"), "playbooks/x", "r1")
            .expect("no loss keeps the outcome");
        assert_eq!(kept, "succeeded");
    }
}
