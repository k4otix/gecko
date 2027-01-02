//! The cyber detect operations: coverage gaps, blindness, log-source
//! recommendations and precision on [`Database`], each read in one transaction, and
//! claims and verdicts on [`MemSession`], written in the session's run.

use chrono::{DateTime, Utc};
use cyber_gecko::detect::{
    self, Blinded, CatalogFilter, CatalogKey, CatalogRequest, ClaimReply, ClaimRequest,
    CoverageGaps, Derived, DetectError, DetectionBasis, DetectionDetail, DetectionVerdict,
    DispositionReply, DispositionRequest, FindingFields, Findings, FindingsBy, FlowReport,
    GraphEdge, GraphNode, Matrix, MatrixRequest, NavigatorLayer, NeighborhoodBasis,
    NeighborhoodRequest, Precision, PrecisionRequest, PrecisionWindow, Procedures,
    ProceduresRequest, PromoteClaimReply, PromoteClaimRequest, RecordFindingReply,
    RecordFindingRequest, ReportRequest, ReportsRequest, ReviseDispositionReply,
    ReviseDispositionRequest, ReviseFindingReply, ReviseFindingRequest, RuleSummary, Sensors,
    SourceRecommendation, SourceReport, SourceReports, StixRow, TelemetryMap, TelemetryMapRequest,
    Threat, ThreatRequest, Threats, ThreatsRequest, Truncation,
};
use cyber_gecko::intel::read::Access;
use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{ActorId, BitemporalPoint, ProvenanceSource};
use serde::{Deserialize, Serialize};

use crate::error::RuntimeError;
use crate::ops::cursor::{CursorDomain, CursorScope, invalid_cursor};
use crate::ops::knowledge::{ConceptDoc, ConceptRow};
use crate::ops::memory::mem_ids;
use crate::ops::non_blank;
use crate::ops::session::{MemSession, Surface};
use crate::ops::sync::require_cyber;
use crate::{Database, RuntimeInner};

/// The arguments of [`MemSession::claim`].
#[derive(Debug, Clone)]
pub struct ClaimOpts {
    /// The detection logic's concept id.
    pub logic_id: String,
    /// The ATT&CK id of the technique it detects.
    pub technique_id: String,
    /// The concept id of the procedure it detects the technique through.
    pub procedure_id: Option<String>,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// In `[0.0, 1.0]`, below 1.0 for a probabilistic method.
    pub confidence: f64,
    /// Ids of the beliefs or episodes the claim is derived from.
    pub evidence: Vec<String>,
    /// Who may see the claim.
    pub visibility: Audience,
    pub source: ProvenanceSource,
}

/// A committed claim, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: ClaimReply,
}

/// The arguments of [`MemSession::record_finding`].
#[derive(Debug, Clone)]
pub struct RecordFindingOpts {
    /// The concept id of the procedure that was searched for.
    pub procedure_id: String,
    /// The concept id of the hunt that made the search; required unless the behavior was
    /// observed.
    pub hunt_id: Option<String>,
    pub fields: FindingFields,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// In `[0.0, 1.0]`, below 1.0 for a probabilistic method.
    pub confidence: f64,
    /// Ids of the beliefs or episodes the finding is derived from.
    pub evidence: Vec<String>,
    /// Who may see the finding.
    pub visibility: Audience,
    pub source: ProvenanceSource,
}

/// A committed finding, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecordFindingOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: RecordFindingReply,
}

/// The arguments of [`MemSession::revise_finding`].
#[derive(Debug, Clone)]
pub struct ReviseFindingOpts {
    /// The current finding to revise.
    pub belief_id: String,
    /// The hunt the revised finding names, which a finding without one gains. `None` keeps
    /// the one it has.
    pub hunt_id: Option<String>,
    pub fields: FindingFields,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// In `[0.0, 1.0]`, below 1.0 for a probabilistic method.
    pub confidence: f64,
    /// Ids of the beliefs or episodes the revised finding is derived from.
    pub evidence: Vec<String>,
    /// Who may see the revised finding; `None` keeps the replaced finding's visibility.
    pub visibility: Option<Audience>,
    /// Why the finding is revised; required and non-blank.
    pub reason: String,
    pub source: ProvenanceSource,
}

/// A committed revision of a finding, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviseFindingOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: ReviseFindingReply,
}

/// The arguments of [`MemSession::disposition`].
#[derive(Debug, Clone)]
pub struct DispositionOpts {
    /// The detection logic's concept id.
    pub logic_id: String,
    pub verdict: DetectionVerdict,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// Ids of the beliefs or episodes the verdict is derived from.
    pub evidence: Vec<String>,
    /// Who may see the verdict.
    pub visibility: Audience,
    pub source: ProvenanceSource,
}

/// A committed verdict, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DispositionOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: DispositionReply,
}

/// The arguments of [`MemSession::promote_claim`].
#[derive(Debug, Clone)]
pub struct PromoteClaimOpts {
    /// The current detection claim to revise.
    pub belief_id: String,
    /// The procedure the revised claim names, which a claim without one gains. The one the
    /// claim has says that it was checked against the present definition. `None` keeps it.
    pub procedure_id: Option<String>,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// In `[0.0, 1.0]`, below 1.0 for a probabilistic method.
    pub confidence: f64,
    /// Ids of the beliefs or episodes the revised claim is derived from.
    pub evidence: Vec<String>,
    /// Who may see the revised claim; `None` keeps the replaced claim's visibility.
    pub visibility: Option<Audience>,
    /// Why the claim is revised; required and non-blank.
    pub reason: String,
    pub source: ProvenanceSource,
}

/// A committed claim revision, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PromoteClaimOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: PromoteClaimReply,
}

/// The arguments of [`MemSession::revise_disposition`].
#[derive(Debug, Clone)]
pub struct ReviseDispositionOpts {
    /// The current verdict to revise.
    pub belief_id: String,
    pub verdict: DetectionVerdict,
    /// As in [`BeliefDraft`](crate::BeliefDraft).
    pub method: Option<Method>,
    /// Ids of the beliefs or episodes the revised verdict is derived from.
    pub evidence: Vec<String>,
    /// Who may see the revised verdict; `None` keeps the replaced verdict's visibility.
    pub visibility: Option<Audience>,
    /// Why the verdict is revised; required and non-blank.
    pub reason: String,
    pub source: ProvenanceSource,
}

/// A committed verdict revision, stamped with the session's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviseDispositionOutcome {
    pub database: String,
    pub actor: String,
    pub run_id: String,
    #[serde(flatten)]
    pub reply: ReviseDispositionReply,
}

impl MemSession {
    /// Claims that a detection logic detects a technique, as a belief committed with
    /// its `technique-detection` edge in this session's run. Evidence this session
    /// recalled links the claim to that recall.
    pub async fn claim(&self, opts: ClaimOpts) -> Result<ClaimOutcome, RuntimeError> {
        self.logged("claim", self.run_id(), async {
            let doing = "claiming a detection";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let req = ClaimRequest::new(
                opts.logic_id,
                opts.technique_id,
                opts.procedure_id,
                opts.method,
                opts.confidence,
                mem_ids(opts.evidence),
                opts.visibility,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result = detect::claim(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| db.detect_error(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(ClaimOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }

    /// Records what a search for one procedure found, or did not find, on one platform in a
    /// stated scope, as a belief committed with its finding edges in this session's run.
    /// Evidence this session recalled links the finding to that recall.
    pub async fn record_finding(
        &self,
        opts: RecordFindingOpts,
    ) -> Result<RecordFindingOutcome, RuntimeError> {
        self.logged("record_finding", self.run_id(), async {
            let doing = "recording a finding";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let derived = Derived {
                method: opts.method,
                confidence: opts.confidence,
                evidence: mem_ids(opts.evidence),
            };
            let req = RecordFindingRequest::new(
                opts.procedure_id,
                opts.hunt_id,
                opts.fields,
                derived,
                opts.visibility,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result = detect::record_finding(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| db.detect_error(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(RecordFindingOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }

    /// Revises a current finding the session's actor may see: ends it as a correction, with a
    /// successor on the same procedure that keeps the ATT&CK ids and the definition the
    /// finding was made with, and rests on each of its assumptions that the actor may see. A
    /// finding on a retired procedure, or with an ending in force, also one still to come, is
    /// refused on `belief_id`.
    pub async fn revise_finding(
        &self,
        opts: ReviseFindingOpts,
    ) -> Result<ReviseFindingOutcome, RuntimeError> {
        self.logged("revise_finding", self.run_id(), async {
            let doing = "revising a finding";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let derived = Derived {
                method: opts.method,
                confidence: opts.confidence,
                evidence: mem_ids(opts.evidence),
            };
            let req = ReviseFindingRequest::new(
                opts.belief_id,
                opts.hunt_id,
                opts.fields,
                derived,
                opts.visibility,
                opts.reason,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result = detect::revise_finding(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| {
                db.detect_error(e, doing)
                    .with_field_renamed("id", "belief_id")
            })?;
            let (database, actor, run_id) = self.stamp();
            Ok(ReviseFindingOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }

    /// Records a verdict on a detection, as a belief committed with its
    /// `alert-disposition` edge in this session's run. Evidence this session
    /// recalled links the verdict to that recall.
    pub async fn disposition(
        &self,
        opts: DispositionOpts,
    ) -> Result<DispositionOutcome, RuntimeError> {
        self.logged("disposition", self.run_id(), async {
            let doing = "recording a verdict";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let req = DispositionRequest::new(
                opts.logic_id,
                opts.verdict,
                opts.method,
                mem_ids(opts.evidence),
                opts.visibility,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result = detect::disposition(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| db.detect_error(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(DispositionOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }

    /// Revises a current detection claim the session's actor may see: ends it as a
    /// correction, with a successor that has the claim's own logic and technique at the
    /// given method, confidence and visibility, and keeps the claim's visible assumptions.
    /// A claim whose technique is retired, or that has an ending in force, also one still to
    /// come, is refused on `belief_id`.
    pub async fn promote_claim(
        &self,
        opts: PromoteClaimOpts,
    ) -> Result<PromoteClaimOutcome, RuntimeError> {
        self.logged("promote_claim", self.run_id(), async {
            let doing = "promoting a claim";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let req = PromoteClaimRequest::new(
                opts.belief_id,
                opts.procedure_id,
                opts.method,
                opts.confidence,
                mem_ids(opts.evidence),
                opts.visibility,
                opts.reason,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result = detect::promote_claim(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| {
                // The caller named the claim, not its technique.
                let e = match e {
                    DetectError::RetiredTechnique { message, .. } => DetectError::InvalidInput {
                        field: "belief_id".into(),
                        message,
                    },
                    other => other,
                };
                db.detect_error(e, doing)
                    .with_field_renamed("id", "belief_id")
            })?;
            let (database, actor, run_id) = self.stamp();
            Ok(PromoteClaimOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }

    /// Revises a current verdict the session's actor may see: ends it as a correction, with
    /// a successor that records `verdict` on the verdict's own logic. The successor
    /// keeps the original's validity, so it stays in the same precision window, and
    /// rests on each of the original's assumptions that the actor may see. A verdict that has
    /// an ending in force, also one still to come, is refused on `belief_id`.
    pub async fn revise_disposition(
        &self,
        opts: ReviseDispositionOpts,
    ) -> Result<ReviseDispositionOutcome, RuntimeError> {
        self.logged("revise_disposition", self.run_id(), async {
            let doing = "revising a verdict";
            let db = self.database();
            require_cyber(&db.inner.extensions()?)?;
            let req = ReviseDispositionRequest::new(
                opts.belief_id,
                opts.verdict,
                opts.method,
                mem_ids(opts.evidence),
                opts.visibility,
                opts.reason,
            )
            .map_err(|e| db.detect_error(e, doing))?;
            let (store, edges) = self.cyber_writer(doing).await?;
            let ctx = self.context(opts.source);
            let result =
                detect::revise_disposition(store.as_ref(), edges.as_ref(), &ctx, req).await;
            let reply = result.map_err(|e| {
                db.detect_error(e, doing)
                    .with_field_renamed("id", "belief_id")
            })?;
            let (database, actor, run_id) = self.stamp();
            Ok(ReviseDispositionOutcome {
                database,
                actor,
                run_id,
                reply,
            })
        })
        .await
    }
}

/// The live techniques no claim holding now that the actor may see detects, in one
/// database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoverageGapsOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    #[serde(flatten)]
    pub report: CoverageGaps,
}

/// The claims holding now that the actor may see and that are blind or unassessed,
/// in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlindedOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    #[serde(flatten)]
    pub report: Blinded,
}

/// The log sources to add to unblind claims, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceRecommendationOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    #[serde(flatten)]
    pub report: SourceRecommendation,
}

/// A detection's precision, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PrecisionOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    #[serde(flatten)]
    pub report: Precision,
}

/// The sensors panel of one database: what its sensor file declares, as stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SensorsOutcome {
    pub database: String,
    #[serde(flatten)]
    pub sensors: Sensors,
}

/// The arguments of [`Database::cyber_threats`], with `q`, `technique` or both.
#[derive(Debug, Clone, Default)]
pub struct ThreatsOpts {
    /// Finds threats as [`StixCatalogOpts::q`] does.
    pub q: Option<String>,
    /// A live technique's ATT&CK id: the threats that use it, themselves or through a
    /// campaign attributed to them.
    pub technique: Option<String>,
    /// Some of `intrusion-set`, `threat-actor`, `campaign`, `malware` and `tool`; all five
    /// when absent.
    pub kinds: Option<Vec<String>>,
    /// Includes revoked, deprecated and retired threats.
    pub include_retired: bool,
    /// With `technique`, lists the threats that a source only names together with it too. They
    /// are counted either way.
    pub include_named_together: bool,
    /// The most rows to list, 1 to 1,000; 50 when absent.
    pub limit: Option<usize>,
}

/// The threats of one database that a search or a technique selects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatsOutcome {
    pub database: String,
    #[serde(flatten)]
    pub threats: Threats,
}

/// The arguments of [`Database::cyber_threat`].
#[derive(Debug, Clone, Default)]
pub struct ThreatOpts {
    /// What `cyber_threats` gives as `id`, or its STIX id, its ATT&CK id or a source's record
    /// key.
    pub id: String,
    /// Lists the techniques known only through its software too. They are counted either way.
    pub include_software_techniques: bool,
    /// Lists the techniques that a source only names together with it too. They are counted
    /// either way.
    pub include_named_together: bool,
    /// Reads the claims and findings holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// One threat of one database, with the claims and findings the actor sees at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub threat: Threat,
}

/// The arguments of [`Database::cyber_reports`].
#[derive(Debug, Clone, Default)]
pub struct ReportsOpts {
    /// Finds sources by their name, by a title or another name of something they hold, by an
    /// ATT&CK id or a CVE id, or by an indicator's whole value; every source when absent.
    pub q: Option<String>,
    /// The most rows to list, 1 to 1,000; 50 when absent.
    pub limit: Option<usize>,
}

/// The intelligence sources of one database that a search finds, or all of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportsOutcome {
    pub database: String,
    #[serde(flatten)]
    pub reports: SourceReports,
}

/// The arguments of [`Database::cyber_report`] and [`Database::cyber_flow`].
#[derive(Debug, Clone, Default)]
pub struct ReportOpts {
    /// The source's id or its name alone: `intel/acme` or `acme`.
    pub source: String,
    /// Reads the claims and findings holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// One intelligence source of one database, with the claims and findings the actor sees at the
/// point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub report: SourceReport,
}

/// The Attack Flow of one intelligence source, with the claims and findings the actor sees at
/// the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub flow: FlowReport,
}

/// The arguments of [`Database::cyber_procedures`].
#[derive(Debug, Clone, Default)]
pub struct ProceduresOpts {
    /// An ATT&CK id, live or retired; every procedure when absent.
    pub technique: Option<String>,
    /// Reads the claims holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The procedures of one database, with the claims the actor sees at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProceduresOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub procedures: Procedures,
}

/// The arguments of [`Database::cyber_findings`], with exactly one of `procedure`,
/// `technique` and `hunt`.
#[derive(Debug, Clone, Default)]
pub struct FindingsOpts {
    /// A procedure's concept id.
    pub procedure: Option<String>,
    /// An ATT&CK id, live or retired.
    pub technique: Option<String>,
    /// A hunt's concept id.
    pub hunt: Option<String>,
    /// Reads the findings holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The findings of one procedure, technique or hunt that the actor sees at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingsOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub findings: Findings,
}

/// The ATT&CK matrix of one database, as the actor sees it at the requested point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub matrix: Matrix,
}

/// The arguments of [`Database::cyber_matrix`].
#[derive(Debug, Clone, Default)]
pub struct MatrixOpts {
    /// Narrows the cells and the evaluation to one platform.
    pub platform: Option<String>,
    /// The adversary whose techniques are marked, by STIX id or ATT&CK id.
    pub overlay: Option<String>,
    /// Reads the claims holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads the claims as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The arguments of [`Database::cyber_telemetry_map`].
#[derive(Debug, Clone, Default)]
pub struct TelemetryMapOpts {
    /// The platform read; chosen by the read when absent.
    pub platform: Option<String>,
    /// The concept the map starts from; every technique with a claim when absent.
    pub start: Option<String>,
    /// Reads the claims and verdicts holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The telemetry map of one database, as the actor sees it at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TelemetryMapOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub map: TelemetryMap,
}

/// The arguments of [`Database::cyber_detections`] and [`Database::cyber_detection`].
#[derive(Debug, Clone, Default)]
pub struct DetectionOpts {
    /// The trailing window whose verdicts count; 7 days when absent.
    pub window: Option<PrecisionWindow>,
    /// Reads the claims and verdicts holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// One detection rule in the list: its document row and its state at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DetectionRow {
    #[serde(flatten)]
    pub row: ConceptRow,
    #[serde(flatten)]
    pub summary: RuleSummary,
}

/// Every detection rule of one database, as the actor sees them at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DetectionsOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    pub basis: DetectionBasis,
    pub window_seconds: u64,
    pub declared_platforms: Vec<String>,
    /// By concept id.
    pub rules: Vec<DetectionRow>,
    pub notes: Vec<String>,
}

/// One detection rule in full: its document and its state at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DetectionOutcome {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    /// Its document, as currently synced.
    pub rule: ConceptDoc,
    #[serde(flatten)]
    pub detail: DetectionDetail,
}

/// The arguments of [`Database::cyber_neighborhood`].
#[derive(Debug, Clone, Default)]
pub struct NeighborhoodOpts {
    /// `1` or `2`; `1` when absent.
    pub hops: Option<u8>,
    /// Comma-separated edge kinds; the default set when absent.
    pub edges: Option<String>,
    /// Admits revoked, deprecated and retired neighbors over any edge.
    pub include_retired: Option<bool>,
    /// The node cap, the seed included.
    pub max_nodes: Option<usize>,
    /// The edge cap.
    pub max_edges: Option<usize>,
    /// Reads the claims holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The typed ego-graph around one concept at the requested point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NeighborhoodOutcome {
    /// The database the read ran against.
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    /// The world time asked for, if any.
    pub as_of: Option<DateTime<Utc>>,
    /// The recorded time asked for, if any.
    pub known_at: Option<DateTime<Utc>>,
    /// What each part of the graph was read at.
    pub basis: NeighborhoodBasis,
    /// The seed's concept id.
    pub seed: String,
    /// The hops requested.
    pub hops: u8,
    /// By hop, then concept id; the seed first.
    pub nodes: Vec<GraphNode>,
    /// By kind priority, then source, then target.
    pub edges: Vec<GraphEdge>,
    pub truncated: Truncation,
}

/// The arguments of [`Database::cyber_stix`].
#[derive(Debug, Clone, Default)]
pub struct StixCatalogOpts {
    /// Comma-separated kinds; every kind when absent.
    pub kinds: Option<String>,
    /// A case-insensitive substring of the title, another name and the ATT&CK id (and the retired ATT&CK id when retired rows are included); a STIX id matches exactly, or by substring when `q` contains `--`.
    pub q: Option<String>,
    /// A stored platform value, compared case-insensitively.
    pub platform: Option<String>,
    /// A tactic's ATT&CK id: the techniques linked to it.
    pub tactic: Option<String>,
    /// Includes revoked, deprecated and retired objects.
    pub include_retired: bool,
    /// The page size; the default when absent.
    pub limit: Option<usize>,
    /// The previous page's `next_cursor`.
    pub cursor: Option<String>,
}

/// One page of the STIX catalog of one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StixCatalogOutcome {
    /// The database the read ran against.
    pub database: String,
    /// Every match, not only this page.
    pub total: u64,
    /// True exactly when `next_cursor` is set.
    pub has_more: bool,
    /// The cursor of the next page, set exactly when more rows follow.
    pub next_cursor: Option<String>,
    /// This page's objects, in catalog order.
    pub rows: Vec<StixRow>,
}

/// The arguments of [`Database::precision`].
#[derive(Debug, Clone)]
pub struct PrecisionOpts {
    /// The detection logic's concept id.
    pub logic_id: String,
    /// The trailing window whose verdicts count.
    pub window: PrecisionWindow,
}

impl Database {
    /// A page of the synced STIX objects that match `opts`, in catalog order. A
    /// database with no STIX synced has no rows.
    pub async fn cyber_stix(
        &self,
        opts: StixCatalogOpts,
    ) -> Result<StixCatalogOutcome, RuntimeError> {
        let doing = "reading the STIX catalog";
        require_cyber(&self.inner.extensions()?)?;
        let filter = CatalogFilter::new(
            opts.kinds.as_deref(),
            opts.q.as_deref(),
            opts.platform.as_deref(),
            opts.tactic.as_deref(),
            opts.include_retired,
        )
        .map_err(|e| self.detect_error(e, doing))?;
        let owned = filter.cursor_filters();
        let filters: Vec<Option<&str>> = owned.iter().map(Option::as_deref).collect();
        let scope = CursorScope {
            domain: CursorDomain::Stix,
            database: &self.name,
            reader: "",
            filters: &filters,
        };
        let seal = self.inner.cursor_seal()?;
        let after = opts
            .cursor
            .as_deref()
            .map(|c| {
                let bytes = seal.open(&scope, c)?;
                CatalogKey::from_bytes(&bytes).ok_or_else(invalid_cursor)
            })
            .transpose()?;
        let req = CatalogRequest::new(filter, opts.limit, after)
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let page = detect::stix_catalog(&reader, &req)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let next_cursor = page
            .last
            .as_ref()
            .map(|key| seal.seal(&scope, &key.to_bytes()))
            .transpose()?;
        Ok(StixCatalogOutcome {
            database: self.name.clone(),
            total: page.total,
            has_more: next_cursor.is_some(),
            next_cursor,
            rows: page.rows,
        })
    }

    /// The live techniques no claim holding now detects, and coverage by tactic.
    pub async fn coverage_gaps(&self) -> Result<CoverageGapsOutcome, RuntimeError> {
        let doing = "reading coverage gaps";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report = detect::coverage_gaps(&reader, &ActorId::new(self.actor.as_str()), Utc::now())
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(CoverageGapsOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            report,
        })
    }

    /// The claims holding now that are blind or unassessed on a declared platform.
    pub async fn blinded(&self) -> Result<BlindedOutcome, RuntimeError> {
        let doing = "checking blindness";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report = detect::blinded(&reader, &ActorId::new(self.actor.as_str()), Utc::now())
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(BlindedOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            report,
        })
    }

    /// The log sources to add, in order, to unblind the most claims.
    pub async fn recommend_sources(&self) -> Result<SourceRecommendationOutcome, RuntimeError> {
        let doing = "recommending log sources";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report =
            detect::recommend_sources(&reader, &ActorId::new(self.actor.as_str()), Utc::now())
                .await
                .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(SourceRecommendationOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            report,
        })
    }

    /// A detection's true-positive precision over a trailing window. A logic the
    /// database does not hold has no verdicts, so its precision is `None`.
    pub async fn precision(&self, opts: PrecisionOpts) -> Result<PrecisionOutcome, RuntimeError> {
        let doing = "reading precision";
        require_cyber(&self.inner.extensions()?)?;
        let req = PrecisionRequest::new(opts.logic_id, opts.window)
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let report =
            detect::precision(&reader, &ActorId::new(self.actor.as_str()), Utc::now(), req)
                .await
                .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(PrecisionOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            report,
        })
    }

    /// The declared platforms, the live sensors and their stale fallback
    /// components; every list is empty when no sensor file is synced.
    pub async fn cyber_sensors(&self) -> Result<SensorsOutcome, RuntimeError> {
        let doing = "reading sensors";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let sensors = detect::sensors(&reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(SensorsOutcome {
            database: self.name.clone(),
            sensors,
        })
    }

    /// Which intelligence sources a call from `surface` may read.
    fn intel_access(&self, surface: Surface) -> Access {
        let setting = self.inner.cfg.intel.agents_read_restricted;
        Access::of(surface.class(), setting)
    }

    /// The groups, threat actors, campaigns and software that a name or an id finds, that use
    /// one technique, or both. It reads what ATT&CK or another source says, and no belief.
    /// `surface` decides whether a restricted source is among them.
    pub async fn cyber_threats(
        &self,
        surface: Surface,
        opts: ThreatsOpts,
    ) -> Result<ThreatsOutcome, RuntimeError> {
        let doing = "reading threats";
        require_cyber(&self.inner.extensions()?)?;
        let req = ThreatsRequest::new(
            opts.q.as_deref(),
            opts.technique,
            opts.kinds.as_deref(),
            opts.include_retired,
            opts.include_named_together,
            opts.limit,
        )
        .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let access = self.intel_access(surface);
        let intel = self
            .inner
            .intel_cache
            .get_or_load(&self.name, access, &reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let threats = detect::threats_with(&reader, &req, &intel)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(ThreatsOutcome {
            database: self.name.clone(),
            threats,
        })
    }

    /// One group, threat actor, campaign or piece of software: its techniques, each with the
    /// claims this database's actor sees at the point, what the sensors can show, and the
    /// procedures and findings held for it. The links are what ATT&CK or another source says,
    /// and `surface` decides whether a restricted source is among them.
    pub async fn cyber_threat(
        &self,
        surface: Surface,
        opts: ThreatOpts,
    ) -> Result<ThreatOutcome, RuntimeError> {
        let doing = "reading a threat";
        require_cyber(&self.inner.extensions()?)?;
        let req = ThreatRequest::new(
            opts.id,
            opts.include_software_techniques,
            opts.include_named_together,
        )
        .map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let actor = ActorId::new(self.actor.as_str());
        let reader = self.snapshot(doing).await?;
        let access = self.intel_access(surface);
        let intel = self
            .inner
            .intel_cache
            .get_or_load(&self.name, access, &reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let threat = detect::threat_with(&reader, &actor, &point, &req, &intel)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(ThreatOutcome {
            database: self.name.clone(),
            actor: self.actor.to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            threat,
        })
    }

    /// The loaded intelligence sources, or those that a name, an id or an indicator's value
    /// finds, each with its marking and how much it holds. It reads no belief. `surface`
    /// decides whether a restricted source is among them.
    pub async fn cyber_reports(
        &self,
        surface: Surface,
        opts: ReportsOpts,
    ) -> Result<ReportsOutcome, RuntimeError> {
        let doing = "reading intelligence sources";
        require_cyber(&self.inner.extensions()?)?;
        let req = ReportsRequest::new(opts.q.as_deref(), opts.limit)
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let access = self.intel_access(surface);
        let intel = self
            .inner
            .intel_cache
            .get_or_load(&self.name, access, &reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let reports = detect::reports_with(&reader, &req, &intel)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(ReportsOutcome {
            database: self.name.clone(),
            reports,
        })
    }

    /// One intelligence source whole: all that its file held and stated, who else has each
    /// thing, and for each technique what [`cyber_threat`](Self::cyber_threat) shows of it. A
    /// restricted source that `surface` may not see is not found, as one that was never loaded.
    pub async fn cyber_report(
        &self,
        surface: Surface,
        opts: ReportOpts,
    ) -> Result<ReportOutcome, RuntimeError> {
        let doing = "reading an intelligence source";
        require_cyber(&self.inner.extensions()?)?;
        let req = ReportRequest::new(opts.source).map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let actor = ActorId::new(self.actor.as_str());
        let reader = self.snapshot(doing).await?;
        let access = self.intel_access(surface);
        let intel = self
            .inner
            .intel_cache
            .get_or_load(&self.name, access, &reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let report = detect::report_with(&reader, &actor, &point, &req, &intel)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(ReportOutcome {
            database: self.name.clone(),
            actor: self.actor.to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            report,
        })
    }

    /// The Attack Flow of one intelligence source, step by step, with where its activity could
    /// first be seen here. A source that [`cyber_report`](Self::cyber_report) does not find is
    /// not found here either, nor is one that holds no flow.
    pub async fn cyber_flow(
        &self,
        surface: Surface,
        opts: ReportOpts,
    ) -> Result<FlowOutcome, RuntimeError> {
        let doing = "reading an Attack Flow";
        require_cyber(&self.inner.extensions()?)?;
        let req = ReportRequest::new(opts.source).map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let actor = ActorId::new(self.actor.as_str());
        let reader = self.snapshot(doing).await?;
        let access = self.intel_access(surface);
        let intel = self
            .inner
            .intel_cache
            .get_or_load(&self.name, access, &reader)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let flow = detect::flow_with(&reader, &actor, &point, &req, &intel)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(FlowOutcome {
            database: self.name.clone(),
            actor: self.actor.to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            flow,
        })
    }

    /// The stored procedures, or those of one technique, each with the claims on it that this
    /// database's actor sees at the point. A parent's id does not select the procedures of its
    /// sub-techniques. The procedures themselves are as currently synced, whatever the point.
    pub async fn cyber_procedures(
        &self,
        opts: ProceduresOpts,
    ) -> Result<ProceduresOutcome, RuntimeError> {
        let doing = "reading procedures";
        require_cyber(&self.inner.extensions()?)?;
        let req =
            ProceduresRequest::new(opts.technique).map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let actor = ActorId::new(self.actor.as_str());
        let reader = self.snapshot(doing).await?;
        let procedures = detect::procedures(&reader, &actor, &point, &req)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(ProceduresOutcome {
            database: self.name.clone(),
            actor: self.actor.to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            procedures,
        })
    }

    /// The findings of one procedure, technique or hunt that this database's actor sees at the
    /// point, and the procedures that lack one. A technique's findings are those made on it,
    /// whatever its procedures list now; the documents are as currently synced.
    pub async fn cyber_findings(
        &self,
        opts: FindingsOpts,
    ) -> Result<FindingsOutcome, RuntimeError> {
        let doing = "reading findings";
        require_cyber(&self.inner.extensions()?)?;
        let by = FindingsBy::one_of(opts.procedure, opts.technique, opts.hunt)
            .map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let actor = ActorId::new(self.actor.as_str());
        let reader = self.snapshot(doing).await?;
        let findings = detect::findings(&reader, &actor, &point, by)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(FindingsOutcome {
            database: self.name.clone(),
            actor: self.actor.to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            findings,
        })
    }

    /// The ATT&CK matrix: every live technique a cell, each claimed one judged
    /// against the current sensors from the claims holding at the requested point.
    pub async fn cyber_matrix(&self, opts: MatrixOpts) -> Result<MatrixOutcome, RuntimeError> {
        let doing = "reading the ATT&CK matrix";
        require_cyber(&self.inner.extensions()?)?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        let req = MatrixRequest {
            platform: opts.platform,
            overlay: opts.overlay,
        };
        let reader = self.snapshot(doing).await?;
        let matrix = detect::matrix(&reader, &ActorId::new(self.actor.as_str()), &point, &req)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(MatrixOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            matrix,
        })
    }

    /// [`Database::cyber_matrix`] as an ATT&CK Navigator layer.
    pub async fn cyber_navigator(&self, opts: MatrixOpts) -> Result<NavigatorLayer, RuntimeError> {
        let out = self.cyber_matrix(opts).await?;
        Ok(detect::layer(
            &out.database,
            &out.actor,
            out.as_of,
            out.known_at,
            &out.matrix,
        ))
    }

    /// The techniques a start reaches on one platform, with the rules that claim them
    /// and the log sources and sensors their analytics need, at the requested point.
    pub async fn cyber_telemetry_map(
        &self,
        opts: TelemetryMapOpts,
    ) -> Result<TelemetryMapOutcome, RuntimeError> {
        let doing = "reading the telemetry map";
        require_cyber(&self.inner.extensions()?)?;
        let req = TelemetryMapRequest::new(opts.platform, opts.start)
            .map_err(|e| self.detect_error(e, doing))?;
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now());
        if PrecisionWindow::DEFAULT.cutoff(point.valid_at()).is_err() {
            let param = if opts.as_of.is_some() {
                "as_of"
            } else {
                "known_at"
            };
            return Err(RuntimeError::InvalidInput {
                field: param.into(),
                message: format!(
                    "{param} is too early: the 7 days of verdicts before it reach past the \
                     earliest representable time"
                ),
            });
        }
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let map = detect::telemetry_map(&reader, &actor, &point, &req)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(TelemetryMapOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            map,
        })
    }

    /// Every detection rule at the requested point: the plain documents tagged
    /// `detection` and every concept with a claim or verdict the actor can see, each
    /// with its document row, status, holding claims and precision over the window.
    pub async fn cyber_detections(
        &self,
        opts: DetectionOpts,
    ) -> Result<DetectionsOutcome, RuntimeError> {
        let doing = "reading the detection rules";
        require_cyber(&self.inner.extensions()?)?;
        let now = Utc::now();
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, now);
        let window = opts.window.unwrap_or(PrecisionWindow::DEFAULT);
        window
            .cutoff(point.valid_at())
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let found = detect::detections(&reader, &ActorId::new(self.actor.as_str()), &point, window)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        let ids = found.rules.keys().cloned().collect();
        let mut rows = self.concept_rows_on(&reader, &ids, now).await?;
        let rules = found
            .rules
            .into_iter()
            .map(|(id, summary)| {
                let row = rows.remove(&id).ok_or_else(|| RuntimeError::Internal {
                    message: format!("{doing}: the rule `{id}` has no concept row"),
                    source: None,
                })?;
                Ok(DetectionRow { row, summary })
            })
            .collect::<Result<Vec<_>, RuntimeError>>()?;
        Ok(DetectionsOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            basis: found.basis,
            window_seconds: found.window_seconds,
            declared_platforms: found.declared_platforms,
            rules,
            notes: found.notes,
        })
    }

    /// The detection rule `id` in full at the requested point: its document, holding
    /// and ended claims, telemetry checklists, verdicts in the window and precision.
    /// Any concept answers, retired or not; anything else is not found.
    pub async fn cyber_detection(
        &self,
        id: &str,
        opts: DetectionOpts,
    ) -> Result<DetectionOutcome, RuntimeError> {
        let doing = "reading a detection rule";
        require_cyber(&self.inner.extensions()?)?;
        non_blank("id", id)?;
        let now = Utc::now();
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, now);
        let window = opts.window.unwrap_or(PrecisionWindow::DEFAULT);
        window
            .cutoff(point.valid_at())
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let rule = self
            .concept_doc_on(&reader, id, now)
            .await?
            .ok_or_else(|| RuntimeError::NotFound {
                resource: "concept".to_string(),
                id: id.to_string(),
                message: format!("concept `{id}` not found"),
            })?;
        let detail = detect::detection(
            &reader,
            &ActorId::new(self.actor.as_str()),
            &point,
            window,
            id,
        )
        .await
        .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(DetectionOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            rule,
            detail,
        })
    }

    /// The typed ego-graph around the concept `id` at the requested point. Any
    /// concept answers as a seed, retired or not; anything else is not found.
    pub async fn cyber_neighborhood(
        &self,
        id: &str,
        opts: NeighborhoodOpts,
    ) -> Result<NeighborhoodOutcome, RuntimeError> {
        let doing = "reading a STIX neighborhood";
        require_cyber(&self.inner.extensions()?)?;
        let req = NeighborhoodRequest::new(
            id,
            opts.hops,
            opts.edges.as_deref(),
            opts.include_retired,
            opts.max_nodes,
            opts.max_edges,
        )
        .map_err(|e| self.detect_error(e, doing))?;
        let now = Utc::now();
        let point = BitemporalPoint::resolve(opts.as_of, opts.known_at, now);
        let reader = self.snapshot(doing).await?;
        let found = detect::neighborhood(&reader, &ActorId::new(self.actor.as_str()), &point, &req)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(NeighborhoodOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            as_of: opts.as_of,
            known_at: opts.known_at,
            basis: found.basis,
            seed: found.seed,
            hops: found.hops,
            nodes: found.nodes,
            edges: found.edges,
            truncated: found.truncated,
        })
    }

    /// The runtime error for a detect failure while `doing`.
    pub(crate) fn detect_error(&self, err: DetectError, doing: &str) -> RuntimeError {
        detect_error(&self.inner, &self.name, err, doing)
    }

    /// The runtime error for a detect read's failure while `doing`: a failed graph
    /// read is a lost server, a missing schema or a storage failure, never the
    /// caller's input.
    pub(crate) fn detect_read_error(&self, err: DetectError, doing: &str) -> RuntimeError {
        match err {
            DetectError::Epistemic(e) => self.inner.graph_error(e, &self.name, doing),
            other => self.detect_error(other, doing),
        }
    }
}

/// The runtime error for a detect failure in `database` while `doing`.
pub(crate) fn detect_error(
    inner: &RuntimeInner,
    database: &str,
    err: DetectError,
    doing: &str,
) -> RuntimeError {
    match err {
        DetectError::InvalidInput { field, message } => {
            RuntimeError::InvalidInput { field, message }
        }
        DetectError::NotFound {
            resource,
            id,
            message,
        } => RuntimeError::NotFound {
            resource,
            id,
            message,
        },
        DetectError::RetiredTechnique { message, .. } => RuntimeError::InvalidInput {
            field: "technique_id".to_string(),
            message,
        },
        DetectError::NotJudgeable { resource, message } => RuntimeError::NotFound {
            resource,
            id: database.to_string(),
            message,
        },
        DetectError::Internal(message) => RuntimeError::Internal {
            message: format!("{doing}: {message}"),
            source: None,
        },
        DetectError::Malformed(message) => RuntimeError::Storage {
            message: format!("{doing}: {message}"),
            source: None,
        },
        DetectError::Epistemic(e) => inner.epistemic_error(e, database, Some(doing)),
    }
}

#[cfg(test)]
mod tests {
    use gecko_extension_api::EpistemicError;

    use super::*;
    use crate::ErrorCode;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;

    #[test]
    fn a_failed_detect_read_is_never_blamed_on_the_caller() {
        let db = runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let err = db.detect_read_error(
            DetectError::Epistemic(EpistemicError::InvalidInput("bad query".into())),
            "reading coverage gaps",
        );
        assert_eq!(err.to_envelope().code, ErrorCode::StorageError, "{err:?}");
        let err = db.detect_read_error(
            DetectError::Epistemic(EpistemicError::Unreachable("gone".into())),
            "reading coverage gaps",
        );
        assert_eq!(
            err.to_envelope().code,
            ErrorCode::TypedbUnreachable,
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_window_before_the_earliest_time_is_refused_before_connecting() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let exts: crate::Extensions =
            vec![crate::config::substrate(), cyber_gecko::extension()].into();
        assert!(rt.inner.extensions.set(exts).is_ok());
        let db = rt.database("d");
        let opts = || DetectionOpts {
            window: Some(PrecisionWindow::new(60).expect("a window")),
            as_of: Some(DateTime::<Utc>::MIN_UTC),
            known_at: None,
        };
        let err = db.cyber_detections(opts()).await.expect_err("a list");
        assert_eq!(err.to_envelope().code, ErrorCode::InvalidInput, "{err:?}");
        let err = db
            .cyber_detection("detections/missing", opts())
            .await
            .expect_err("a rule");
        assert_eq!(err.to_envelope().code, ErrorCode::InvalidInput, "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bad_stix_read_input_is_refused_before_connecting() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let exts: crate::Extensions =
            vec![crate::config::substrate(), cyber_gecko::extension()].into();
        assert!(rt.inner.extensions.set(exts).is_ok());
        let db = rt.database("d");
        for opts in [
            StixCatalogOpts {
                limit: Some(0),
                ..Default::default()
            },
            StixCatalogOpts {
                kinds: Some("no-such-kind".into()),
                ..Default::default()
            },
            StixCatalogOpts {
                cursor: Some("not-a-cursor".into()),
                ..Default::default()
            },
        ] {
            let err = db.cyber_stix(opts.clone()).await.expect_err("a catalog");
            assert_eq!(
                err.to_envelope().code,
                ErrorCode::InvalidInput,
                "{opts:?}: {err:?}"
            );
        }
        for (id, opts) in [
            ("", NeighborhoodOpts::default()),
            (
                "stix/attack-pattern/t1",
                NeighborhoodOpts {
                    hops: Some(3),
                    ..Default::default()
                },
            ),
            (
                "stix/attack-pattern/t1",
                NeighborhoodOpts {
                    edges: Some("uses,no-such-edge".into()),
                    ..Default::default()
                },
            ),
        ] {
            let err = db
                .cyber_neighborhood(id, opts.clone())
                .await
                .expect_err("a neighborhood");
            assert_eq!(
                err.to_envelope().code,
                ErrorCode::InvalidInput,
                "{id:?} {opts:?}: {err:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_extension_declaration_fails_a_cyber_write_before_connecting() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let exts: crate::Extensions = vec![
            crate::config::substrate(),
            cyber_gecko::extension(),
            Box::new(crate::config::BadExt) as Box<_>,
        ]
        .into();
        assert!(rt.inner.extensions.set(exts).is_ok());
        let err = rt
            .database("d")
            .mem_session(crate::Surface::Http)
            .claim(ClaimOpts {
                logic_id: "detections/d".into(),
                technique_id: "T1059.001".into(),
                procedure_id: None,
                method: Some(Method::HumanAssertion),
                confidence: 0.5,
                evidence: vec![],
                visibility: Audience::Private,
                source: ProvenanceSource::Manual,
            })
            .await
            .expect_err("a bad declaration");
        assert_eq!(err.to_envelope().code, ErrorCode::SchemaError, "{err:?}");
    }
}
