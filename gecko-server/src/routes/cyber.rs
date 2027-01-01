//! The cyber detection routes. Reads count only the claims and verdicts the actor
//! may see, as the configured actor or as `view_as`; the writes run as the configured
//! actor with a `manual` source and a person's authority, in a fresh memory session
//! under a shared hold on the database, and write the visibility the body names
//! (`private` when it names none). Every route is `403 FEATURE_DISABLED` unless the
//! config enables the cyber extension.

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use chrono::{DateTime, Utc};
use gecko_runtime::policy::validate_intel_source_name;
use gecko_runtime::{
    Audience, BlindedOutcome, ClaimOpts, ClaimOutcome, CoverageGapsOutcome, DetectionOpts,
    DetectionOutcome, DetectionVerdict, DetectionsOutcome, DispositionOpts, DispositionOutcome,
    FindingFields, FindingOutcome, FindingsOpts, FindingsOutcome, FlowOutcome, IntelSourcesOutcome,
    KebabAudience, KebabMethod, MatrixOpts, MatrixOutcome, Method, NavigatorLayer,
    NeighborhoodOpts, NeighborhoodOutcome, PrecisionOpts, PrecisionOutcome, PrecisionWindow,
    ProceduresOpts, ProceduresOutcome, PromoteClaimOpts, PromoteClaimOutcome, ProvenanceSource,
    RecordFindingOpts, RecordFindingOutcome, RemoveIntelOutcome, ReportOpts, ReportOutcome,
    ReportsOpts, ReportsOutcome, ReviseDispositionOpts, ReviseDispositionOutcome,
    ReviseFindingOpts, ReviseFindingOutcome, SensorsOutcome, SourceRecommendationOutcome,
    StixCatalogOpts, StixCatalogOutcome, Surface, TelemetryMapOpts, TelemetryMapOutcome,
    ThreatOpts, ThreatOutcome, ThreatsOpts, ThreatsOutcome, kebab,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::db::{PlainDb, ReadDb, WriteDb};
use crate::error::{ApiError, ServerErrorCode};
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::locks::{HoldGuard, HoldKind, Holder};
use crate::openapi::{ApiRouter, DescribeInput, Op, Operation, ParamIn, Schemas};
use crate::routes::{required_id, run_held};
use crate::state::AppState;

const TAG: &str = "cyber";

/// Errors a cyber read can answer with.
const READ_ERRORS: [&str; 8] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "FEATURE_DISABLED",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a blindness or matrix read can answer with: a cyber read's, plus
/// `NOT_FOUND` while the database holds no sensor file or no ATT&CK detection
/// strategies (blindness), or when a matrix overlay names no ATT&CK object, a
/// telemetry map's start no concept, or an id no threat.
const JUDGED_READ_ERRORS: [&str; 9] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "NOT_FOUND",
    "FEATURE_DISABLED",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors the removal of an intelligence source can answer with.
const REMOVE_INTEL_ERRORS: [&str; 11] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "NOT_FOUND",
    "FEATURE_DISABLED",
    "CONFIG_ERROR",
    "CONFLICT",
    "SCHEMA_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// The `{source}` path segment, decoded and checked before the database is looked up.
struct SourcePath(String);

#[derive(Deserialize)]
struct SourceSegment {
    source: String,
}

impl FromRequestParts<AppState> for SourcePath {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Path(SourceSegment { source }) =
            Path::<SourceSegment>::from_request_parts(parts, state)
                .await
                .map_err(|e| ApiError::invalid_input("source", e.body_text()))?;
        validate_intel_source_name(&source)?;
        Ok(SourcePath(source))
    }
}

impl DescribeInput for SourcePath {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_parameter(
            "source",
            ParamIn::Path,
            true,
            json!({"type": "string", "description": "The intelligence source's name."}),
        );
    }
}

/// Errors a cyber write can answer with.
const WRITE_ERRORS: [&str; 14] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "ENTRENCHMENT_VIOLATION",
    "DATABASE_NOT_FOUND",
    "FEATURE_DISABLED",
    "CONFIG_ERROR",
    "CONFLICT",
    "LEDGER_CONTENDED",
    "NOT_FOUND",
    "SCHEMA_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// The detection whose precision is read, and the window that bounds the verdicts.
#[derive(Deserialize, JsonSchema)]
pub struct PrecisionQuery {
    /// The detection logic's concept id.
    pub id: String,
    /// The trailing window, in whole seconds, whose verdicts count.
    pub window: u64,
}

/// What a matrix read narrows to and marks, and the point its claims are read at.
#[derive(Deserialize, JsonSchema)]
pub struct MatrixQuery {
    /// Narrows the cells and the evaluation to one platform, spelled as ATT&CK or
    /// the sensor file spells it.
    pub platform: Option<String>,
    /// Marks the techniques an adversary uses, by STIX id or ATT&CK id (e.g. `G0016`).
    pub overlay: Option<String>,
    /// Reads the claims holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads the claims as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<MatrixQuery> for MatrixOpts {
    fn from(q: MatrixQuery) -> Self {
        MatrixOpts {
            platform: q.platform,
            overlay: q.overlay,
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// What a telemetry map starts from, the platform it reads, and the point its claims and
/// verdicts are read at.
#[derive(Deserialize, JsonSchema)]
pub struct TelemetryMapQuery {
    /// The platform read, spelled as ATT&CK or the sensor file spells it; chosen by the
    /// read when absent.
    pub platform: Option<String>,
    /// A concept id: an adversary, software, a campaign, a technique or a document.
    /// Every technique with a claim when absent.
    pub start: Option<String>,
    /// Reads the claims and verdicts holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<TelemetryMapQuery> for TelemetryMapOpts {
    fn from(q: TelemetryMapQuery) -> Self {
        TelemetryMapOpts {
            platform: q.platform,
            start: q.start,
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// The technique whose procedures are read, or every procedure when none is named, and the
/// point the claims on them are read at.
#[derive(Deserialize, JsonSchema)]
pub struct ProceduresQuery {
    /// An ATT&CK id, live or retired: every procedure when absent, and a parent's id does not select its sub-techniques' procedures.
    pub technique: Option<String>,
    /// Reads the claims holding at this world time; the procedures are always as currently synced.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<ProceduresQuery> for ProceduresOpts {
    fn from(q: ProceduresQuery) -> Self {
        ProceduresOpts {
            technique: q.technique,
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// The findings read: one procedure's, one technique's or one hunt's, and the point they are
/// read at. Exactly one of `procedure`, `technique` and `hunt` names what is read.
#[derive(Deserialize, JsonSchema)]
pub struct FindingsQuery {
    /// The concept id of a procedure whose findings are read.
    pub procedure: Option<String>,
    /// An ATT&CK id, live or retired: the findings made on it, whatever its procedures list at
    /// present.
    pub technique: Option<String>,
    /// The concept id of a hunt: the findings that it made.
    pub hunt: Option<String>,
    /// Reads the findings holding at this world time; the documents and ATT&CK are always as
    /// currently synced.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads the findings as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<FindingsQuery> for FindingsOpts {
    fn from(q: FindingsQuery) -> Self {
        FindingsOpts {
            procedure: q.procedure,
            technique: q.technique,
            hunt: q.hunt,
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// The threats a search finds: `q`, `technique` or both name what is searched for.
#[derive(Deserialize, JsonSchema)]
pub struct ThreatsQuery {
    /// Part of any of its names, compared case-insensitively, or its ATT&CK or STIX id.
    pub q: Option<String>,
    /// A live technique's ATT&CK id: those that use it, themselves or through a campaign attributed to them.
    pub technique: Option<String>,
    /// Comma-separated kinds to find: intrusion-set, threat-actor, campaign, malware, tool; all five when absent.
    pub kinds: Option<String>,
    /// Includes revoked, deprecated and retired ones; `false` when absent.
    pub include_retired: Option<bool>,
    /// With `technique`, adds those that a source only names together with it, last; `false` when absent. `named_together_only` counts them.
    pub include_named_together: Option<bool>,
    /// The most rows to list, `1..=1000`; 50 when absent.
    pub limit: Option<usize>,
}

impl From<ThreatsQuery> for ThreatsOpts {
    fn from(q: ThreatsQuery) -> Self {
        let kinds = q.kinds.as_deref();
        ThreatsOpts {
            q: q.q,
            technique: q.technique,
            kinds: kinds.map(|k| k.split(',').map(str::to_string).collect()),
            include_retired: q.include_retired.unwrap_or(false),
            include_named_together: q.include_named_together.unwrap_or(false),
            limit: q.limit,
        }
    }
}

/// The threat read, and the point its claims and findings are read at.
#[derive(Deserialize, JsonSchema)]
pub struct ThreatQuery {
    /// The `id` of a row of `cyberThreats`, or its STIX id, its ATT&CK id or a source's record key.
    pub id: String,
    /// Lists the techniques known only through its software too; `false` when absent. They are counted either way.
    pub include_software_techniques: Option<bool>,
    /// Lists the techniques that a source only names together with it, last; `false` when absent. They are counted either way.
    pub include_named_together: Option<bool>,
    /// Reads the claims and findings holding at this world time; ATT&CK, the sensors and the
    /// documents are always as currently synced.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<ThreatQuery> for ThreatOpts {
    fn from(q: ThreatQuery) -> Self {
        ThreatOpts {
            id: q.id,
            include_software_techniques: q.include_software_techniques.unwrap_or(false),
            include_named_together: q.include_named_together.unwrap_or(false),
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// The intelligence sources a search finds.
#[derive(Deserialize, JsonSchema)]
pub struct ReportsQuery {
    /// Part of its name, or of a title or another name of something it holds; an ATT&CK id or a CVE id; or an indicator's whole value, defanged or not. In any case. Every source when absent.
    pub q: Option<String>,
    /// The most rows to list, `1..=1000`; 50 when absent.
    pub limit: Option<usize>,
}

impl From<ReportsQuery> for ReportsOpts {
    fn from(ReportsQuery { q, limit }: ReportsQuery) -> Self {
        ReportsOpts { q, limit }
    }
}

/// The intelligence source read, whole or its flow, and the point its claims and findings are read at.
#[derive(Deserialize, JsonSchema)]
pub struct ReportQuery {
    /// The `source` of a row of `cyberReports`, such as `intel/acme`, or its name alone.
    pub source: String,
    /// Reads the claims and findings holding at this world time; ATT&CK, the sensors, the
    /// documents and the sources are always as currently synced.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

impl From<ReportQuery> for ReportOpts {
    fn from(q: ReportQuery) -> Self {
        ReportOpts {
            source: q.source,
            as_of: q.as_of,
            known_at: q.known_at,
        }
    }
}

/// What the STIX catalog lists: the filters, the page size and the page to resume at.
#[derive(Deserialize, JsonSchema)]
pub struct StixQuery {
    /// Comma-separated STIX kinds to list: intrusion-set, threat-actor, campaign, malware, tool, attack-pattern, course-of-action, tactic; all when absent.
    #[serde(rename = "type")]
    pub kinds: Option<String>,
    /// A case-insensitive substring of the title, another name and the ATT&CK id (and the retired ATT&CK id when retired rows are included); a STIX id matches exactly, or by substring when `q` contains `--`.
    pub q: Option<String>,
    /// A stored platform value, compared case-insensitively.
    pub platform: Option<String>,
    /// A tactic's ATT&CK id: lists the techniques linked to it.
    pub tactic: Option<String>,
    /// Includes revoked, deprecated and retired objects; `false` when absent.
    pub include_retired: Option<bool>,
    /// The page size, `1..=200`; 50 when absent.
    pub limit: Option<usize>,
    /// The previous page's `next_cursor`.
    pub cursor: Option<String>,
}

impl From<StixQuery> for StixCatalogOpts {
    fn from(q: StixQuery) -> Self {
        StixCatalogOpts {
            kinds: q.kinds,
            q: q.q,
            platform: q.platform,
            tactic: q.tactic,
            include_retired: q.include_retired.unwrap_or(false),
            limit: q.limit,
            cursor: q.cursor,
        }
    }
}

/// The concept a neighborhood is walked around, how far, and the point its claims
/// are read at.
#[derive(Deserialize, JsonSchema)]
pub struct NeighborhoodQuery {
    /// The seed's concept id.
    pub id: String,
    /// The hops to walk, `1` or `2`; `1` when absent.
    pub hops: Option<u8>,
    /// Comma-separated edge kinds to walk: technique-detection, subtechnique-of, revoked-by, attributed-to, uses, mitigates, indicates, technique-tactic; all but technique-tactic when absent.
    pub edges: Option<String>,
    /// Admits revoked, deprecated and retired neighbors over any edge.
    pub include_retired: Option<bool>,
    /// The node cap, the seed included, `2..=500`; 150 when absent.
    pub max_nodes: Option<usize>,
    /// The edge cap, `1..=2000`; 600 when absent.
    pub max_edges: Option<usize>,
    /// Reads the claims holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The point a detections read evaluates claims and verdicts at, and the window
/// whose verdicts count.
#[derive(Deserialize, JsonSchema)]
pub struct DetectionsQuery {
    /// The trailing window, in whole seconds, whose verdicts count; 7 days when absent.
    pub window: Option<u64>,
    /// Reads the claims and verdicts holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The detection rule read in full, and the point and window it is read at.
#[derive(Deserialize, JsonSchema)]
pub struct DetectionQuery {
    /// The rule's concept id.
    pub id: String,
    /// The trailing window, in whole seconds, whose verdicts count; 7 days when absent.
    pub window: Option<u64>,
    /// Reads the claims and verdicts holding at this world time.
    pub as_of: Option<DateTime<Utc>>,
    /// Reads them as recorded at this time; alone, also the world time.
    pub known_at: Option<DateTime<Utc>>,
}

/// The detections options of `window`, `as_of` and `known_at`; a present `window`
/// outside its range is `400 INVALID_INPUT` on `window`, never the default.
fn detection_opts(
    window: Option<u64>,
    as_of: Option<DateTime<Utc>>,
    known_at: Option<DateTime<Utc>>,
) -> Result<DetectionOpts, ApiError> {
    let window = window
        .map(|w| {
            PrecisionWindow::new(w).map_err(|e| ApiError::invalid_input("window", e.to_string()))
        })
        .transpose()?;
    Ok(DetectionOpts {
        window,
        as_of,
        known_at,
    })
}

/// A claim that a detection logic detects a technique.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimBody {
    /// The detection logic's concept id.
    pub logic_id: String,
    /// The ATT&CK id of the technique it detects.
    pub technique_id: String,
    /// The concept id of the procedure the detection sees the technique through; without it, the claim does not say which way of performing the technique it covers.
    pub procedure_id: Option<String>,
    /// How the claim was established.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: f64,
    /// The memory ids the claim is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the claim; `private` when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
}

/// A search for a procedure and what it found, in a stated scope.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordFindingBody {
    /// The concept id of the procedure that was searched for.
    pub procedure_id: String,
    /// The concept id of the hunt that made the search; required unless the outcome is `observed`.
    pub hunt_id: Option<String>,
    /// One of the platforms the procedure lists, which the search covered.
    pub platform: String,
    /// What the search found: `observed`, `not-observed` or `inconclusive`.
    pub outcome: FindingOutcome,
    /// The start of the period searched: `YYYY-MM-DD`, or an RFC 3339 time.
    pub from: String,
    /// The end of the period searched, in the same forms; a date means the end of that day.
    pub to: String,
    /// Which part of the estate was searched, in words.
    pub location: String,
    /// What was searched, at least one log source.
    pub log_sources: Vec<String>,
    /// What was left out, in words; required for `not-observed`.
    pub not_examined: Option<String>,
    /// Why nothing can be said either way; required for `inconclusive` and refused otherwise.
    pub inconclusive_because: Option<String>,
    /// How the finding was established.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: f64,
    /// The memory ids the finding is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the finding; `private` when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
}

/// A finding to replace by a revised one.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviseFindingBody {
    /// The current finding to replace.
    pub belief_id: String,
    /// Adds a hunt, by its concept id, to a finding without one; another than the finding's own
    /// is refused. A finding keeps its hunt when this is absent.
    pub hunt_id: Option<String>,
    /// One of the platforms the procedure lists, which the search covered.
    pub platform: String,
    /// What the search found: `observed`, `not-observed` or `inconclusive`.
    pub outcome: FindingOutcome,
    /// The start of the period searched: `YYYY-MM-DD`, or an RFC 3339 time.
    pub from: String,
    /// The end of the period searched, in the same forms; a date means the end of that day.
    pub to: String,
    /// Which part of the estate was searched, in words.
    pub location: String,
    /// What was searched, at least one log source.
    pub log_sources: Vec<String>,
    /// What was left out, in words; required for `not-observed`.
    pub not_examined: Option<String>,
    /// Why nothing can be said either way; required for `inconclusive` and refused otherwise.
    pub inconclusive_because: Option<String>,
    /// How the revised finding was established.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: f64,
    /// The memory ids the revised finding is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the revised finding; the replaced finding's visibility when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
    /// Why the finding is revised, not why it is inconclusive; required and not blank.
    pub reason: String,
}

/// A verdict on a detection's alert.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DispositionBody {
    /// The detection logic's concept id.
    pub logic_id: String,
    /// The verdict.
    pub verdict: DetectionVerdict,
    /// How the verdict was reached.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// The memory ids the verdict is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the verdict; `private` when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
}

/// A claim to replace by a revised one.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromoteClaimBody {
    /// The current claim to replace.
    pub belief_id: String,
    /// Adds a procedure to a claim that names none, which narrows it. Naming the one it has says that the claim was checked against the present definition; another one is refused.
    pub procedure_id: Option<String>,
    /// How the revised claim was established.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: f64,
    /// The memory ids the revised claim is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the revised claim; the replaced claim's visibility when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
    /// Why the claim is replaced; required and not blank.
    pub reason: String,
}

/// A verdict to replace by a revised one.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviseDispositionBody {
    /// The current verdict to replace.
    pub belief_id: String,
    /// The revised verdict.
    pub verdict: DetectionVerdict,
    /// How the revised verdict was reached.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// The memory ids the revised verdict is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Who may see the revised verdict; the replaced verdict's visibility when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
    /// Why the verdict is replaced; required and not blank.
    pub reason: String,
}

/// Adds the cyber routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/cyber/coverage-gaps",
        Op {
            id: "cyberCoverageGaps",
            summary: "The live techniques no claim visible to the reader covers, and coverage by tactic",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        coverage_gaps,
    )
    .get(
        "/api/v1/db/{db}/cyber/blinded",
        Op {
            id: "cyberBlinded",
            summary: "The claims visible to the reader that are blind or unassessed on a declared platform",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        blinded,
    )
    .get(
        "/api/v1/db/{db}/cyber/recommend-sources",
        Op {
            id: "cyberRecommendSources",
            summary: "The log sources to add, in order, to unblind the most claims visible to the reader",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        recommend_sources,
    )
    .get(
        "/api/v1/db/{db}/cyber/precision",
        Op {
            id: "cyberPrecision",
            summary: "A detection's true-positive precision over a trailing window, from the verdicts visible to the reader, split by entrenchment tier",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        precision,
    )
    .get(
        "/api/v1/db/{db}/cyber/sensors",
        Op {
            id: "cyberSensors",
            summary: "The declared platforms, the live sensors and their fallback components that match no data component",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        sensors,
    )
    .get(
        "/api/v1/db/{db}/cyber/intel-sources",
        Op {
            id: "cyberIntelSources",
            summary: "The intelligence sources, each with its marking, when it was loaded and how much it says",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        intel_sources,
    )
    .delete(
        "/api/v1/db/{db}/cyber/intel-sources/{source}",
        Op {
            id: "cyberRemoveIntel",
            summary: "Remove one intelligence source with all it says; its name stays, retired, while a belief refers to it",
            tag: TAG,
            errors: &REMOVE_INTEL_ERRORS,
        },
        remove_intel,
    )
    .get(
        "/api/v1/db/{db}/cyber/procedures",
        Op {
            id: "cyberProcedures",
            summary: "The procedures the team has written down, each an observable way to perform an ATT&CK technique, or those of one technique, with the claims on them at a point in time",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        procedures,
    )
    .get(
        "/api/v1/db/{db}/cyber/findings",
        Op {
            id: "cyberFindings",
            summary: "The findings on one procedure, on a technique, or of a hunt, as the reader sees them at a point, with the procedures that a technique or hunt has none for",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        findings,
    )
    .get(
        "/api/v1/db/{db}/cyber/matrix",
        Op {
            id: "cyberMatrix",
            summary: "The ATT&CK matrix: every live technique, its status from the claims visible to the reader at a point, and an optional threat overlay",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        matrix,
    )
    .get(
        "/api/v1/db/{db}/cyber/matrix/navigator",
        Op {
            id: "cyberMatrixNavigator",
            summary: "The ATT&CK matrix as an ATT&CK Navigator layer (format 4.5), with no envelope",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        navigator,
    )
    .get(
        "/api/v1/db/{db}/cyber/telemetry-map",
        Op {
            id: "cyberTelemetryMap",
            summary: "Detection rules, the techniques they claim, and the log sources and sensors those need, on one platform: what a start reaches, from the claims and verdicts visible to the reader at a point",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        telemetry_map,
    )
    .get(
        "/api/v1/db/{db}/cyber/detections",
        Op {
            id: "cyberDetections",
            summary: "Every detection rule with its status, holding claims and precision over a window, from the claims and verdicts visible to the reader at a point",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        detections,
    )
    .get(
        "/api/v1/db/{db}/cyber/detection",
        Op {
            id: "cyberDetection",
            summary: "One detection rule in full: its document, holding and ended claims, telemetry checklists, verdicts in a window and precision, as visible to the reader at a point",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        detection,
    )
    .get(
        "/api/v1/db/{db}/cyber/threats",
        Op {
            id: "cyberThreats",
            summary: "The groups, threat actors, campaigns and software that a name or an id matches, or that use a technique, themselves or through a campaign",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        threats,
    )
    .get(
        "/api/v1/db/{db}/cyber/threat",
        Op {
            id: "cyberThreat",
            summary: "One group, threat actor, campaign or piece of software: each technique it uses, with the claims and findings the reader sees at a point, what the sensors can show, and the procedures tied to it",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        threat,
    )
    .get(
        "/api/v1/db/{db}/cyber/reports",
        Op {
            id: "cyberReports",
            summary: "The loaded intelligence sources, or those that a name, an ATT&CK or CVE id or an indicator's value finds, each with its marking and how much it holds",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        reports,
    )
    .get(
        "/api/v1/db/{db}/cyber/report",
        Op {
            id: "cyberReport",
            summary: "One intelligence source whole: all it holds and states, who else has each thing, and for each technique the claims and findings the reader sees at a point, what the sensors can show, and the procedures tied to it",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        report,
    )
    .get(
        "/api/v1/db/{db}/cyber/flow",
        Op {
            id: "cyberFlow",
            summary: "The Attack Flow of one intelligence source, step by step: what each step is, what follows it, where its technique could be seen here, which visible steps come first and which ends can be reached unseen",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        flow,
    )
    .get(
        "/api/v1/db/{db}/cyber/stix",
        Op {
            id: "cyberStix",
            summary: "A page of the synced STIX objects, filtered by kind, text, platform and tactic",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        stix,
    )
    .get(
        "/api/v1/db/{db}/cyber/stix/neighborhood",
        Op {
            id: "cyberStixNeighborhood",
            summary: "The typed ego-graph around one concept, with detection edges from the claims visible to the reader at a point",
            tag: TAG,
            errors: &JUDGED_READ_ERRORS,
        },
        stix_neighborhood,
    )
    .post(
        "/api/v1/db/{db}/cyber/claim",
        Op {
            id: "cyberClaim",
            summary: "Claim that a detection logic detects a technique",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        claim,
    )
    .post(
        "/api/v1/db/{db}/cyber/disposition",
        Op {
            id: "cyberDisposition",
            summary: "Record a verdict on a detection's alert",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        disposition,
    )
    .post(
        "/api/v1/db/{db}/cyber/claim/promote",
        Op {
            id: "cyberPromoteClaim",
            summary: "Promote or revise a detection claim",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        promote_claim,
    )
    .post(
        "/api/v1/db/{db}/cyber/disposition/revise",
        Op {
            id: "cyberReviseDisposition",
            summary: "Revise a verdict on a detection's alert",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        revise_disposition,
    )
    .post(
        "/api/v1/db/{db}/cyber/finding",
        Op {
            id: "cyberRecordFinding",
            summary: "Record what a search for a procedure found, in a stated scope",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        record_finding,
    )
    .post(
        "/api/v1/db/{db}/cyber/finding/revise",
        Op {
            id: "cyberReviseFinding",
            summary: "Revise a recorded finding, replacing it by a corrected one",
            tag: TAG,
            errors: &WRITE_ERRORS,
        },
        revise_finding,
    )
}

/// Admits a request only when the config enables the cyber extension, else `403
/// FEATURE_DISABLED`. It reads the config alone, so it runs before the database is
/// checked.
pub struct CyberEnabled;

impl FromRequestParts<AppState> for CyberEnabled {
    type Rejection = ApiError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        CyberEnabled::check(state).map(|()| CyberEnabled)
    }
}

impl CyberEnabled {
    /// `Ok` when the feature is enabled, else the `403 FEATURE_DISABLED` answer.
    pub fn check(state: &AppState) -> Result<(), ApiError> {
        if state.rt.cyber_enabled() {
            return Ok(());
        }
        Err(ApiError::server(
            ServerErrorCode::FeatureDisabled,
            "the cyber extension is not enabled; list it under [extensions] enabled",
        ))
    }
}

impl DescribeInput for CyberEnabled {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_gate(CyberEnabled::check);
    }
}

/// A shared cyber-write hold on `db`, or `409 CONFLICT`.
fn hold(state: &AppState, db: &WriteDb) -> Result<HoldGuard, ApiError> {
    state
        .locks
        .try_shared(db.0.name(), Holder::request(HoldKind::CyberWrite))
        .map_err(ApiError::from)
}

async fn coverage_gaps(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
) -> ApiResult<CoverageGapsOutcome> {
    Ok(ApiJson(db.coverage_gaps().await?))
}

async fn blinded(_: CyberEnabled, ReadDb { db, .. }: ReadDb) -> ApiResult<BlindedOutcome> {
    Ok(ApiJson(db.blinded().await?))
}

async fn recommend_sources(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
) -> ApiResult<SourceRecommendationOutcome> {
    Ok(ApiJson(db.recommend_sources().await?))
}

async fn sensors(_: CyberEnabled, PlainDb(db): PlainDb) -> ApiResult<SensorsOutcome> {
    Ok(ApiJson(db.cyber_sensors().await?))
}

async fn intel_sources(_: CyberEnabled, PlainDb(db): PlainDb) -> ApiResult<IntelSourcesOutcome> {
    Ok(ApiJson(db.intel_sources().await?))
}

async fn remove_intel(
    _: CyberEnabled,
    State(state): State<AppState>,
    SourcePath(source): SourcePath,
    PlainDb(db): PlainDb,
) -> ApiResult<RemoveIntelOutcome> {
    let holder = Holder::request(HoldKind::RemoveIntel);
    let guard = state.locks.try_exclusive(db.name(), holder)?;
    run_held(guard, async move { db.remove_intel(&source).await }).await
}

async fn procedures(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ProceduresQuery>,
) -> ApiResult<ProceduresOutcome> {
    Ok(ApiJson(db.cyber_procedures(q.into()).await?))
}

async fn findings(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<FindingsQuery>,
) -> ApiResult<FindingsOutcome> {
    Ok(ApiJson(db.cyber_findings(q.into()).await?))
}

async fn matrix(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<MatrixQuery>,
) -> ApiResult<MatrixOutcome> {
    Ok(ApiJson(db.cyber_matrix(q.into()).await?))
}

async fn telemetry_map(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<TelemetryMapQuery>,
) -> ApiResult<TelemetryMapOutcome> {
    Ok(ApiJson(db.cyber_telemetry_map(q.into()).await?))
}

async fn navigator(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<MatrixQuery>,
) -> ApiResult<NavigatorLayer> {
    Ok(ApiJson(db.cyber_navigator(q.into()).await?))
}

async fn detections(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<DetectionsQuery>,
) -> ApiResult<DetectionsOutcome> {
    let opts = detection_opts(q.window, q.as_of, q.known_at)?;
    Ok(ApiJson(db.cyber_detections(opts).await?))
}

async fn detection(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<DetectionQuery>,
) -> ApiResult<DetectionOutcome> {
    let id = required_id(&q.id)?;
    let opts = detection_opts(q.window, q.as_of, q.known_at)?;
    Ok(ApiJson(db.cyber_detection(id, opts).await?))
}

async fn precision(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<PrecisionQuery>,
) -> ApiResult<PrecisionOutcome> {
    let logic_id = required_id(&q.id)?;
    let window = PrecisionWindow::new(q.window)
        .map_err(|e| ApiError::invalid_input("window", e.to_string()))?;
    let opts = PrecisionOpts {
        logic_id: logic_id.to_string(),
        window,
    };
    Ok(ApiJson(db.precision(opts).await?))
}

async fn threats(
    _: CyberEnabled,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<ThreatsQuery>,
) -> ApiResult<ThreatsOutcome> {
    Ok(ApiJson(db.cyber_threats(Surface::Http, q.into()).await?))
}

async fn threat(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ThreatQuery>,
) -> ApiResult<ThreatOutcome> {
    Ok(ApiJson(db.cyber_threat(Surface::Http, q.into()).await?))
}

async fn reports(
    _: CyberEnabled,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<ReportsQuery>,
) -> ApiResult<ReportsOutcome> {
    Ok(ApiJson(db.cyber_reports(Surface::Http, q.into()).await?))
}

async fn report(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ReportQuery>,
) -> ApiResult<ReportOutcome> {
    Ok(ApiJson(db.cyber_report(Surface::Http, q.into()).await?))
}

async fn flow(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ReportQuery>,
) -> ApiResult<FlowOutcome> {
    Ok(ApiJson(db.cyber_flow(Surface::Http, q.into()).await?))
}

async fn stix(
    _: CyberEnabled,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<StixQuery>,
) -> ApiResult<StixCatalogOutcome> {
    Ok(ApiJson(db.cyber_stix(q.into()).await?))
}

async fn stix_neighborhood(
    _: CyberEnabled,
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<NeighborhoodQuery>,
) -> ApiResult<NeighborhoodOutcome> {
    let id = required_id(&q.id)?;
    let opts = NeighborhoodOpts {
        hops: q.hops,
        edges: q.edges,
        include_retired: q.include_retired,
        max_nodes: q.max_nodes,
        max_edges: q.max_edges,
        as_of: q.as_of,
        known_at: q.known_at,
    };
    Ok(ApiJson(db.cyber_neighborhood(id, opts).await?))
}

async fn claim(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<ClaimBody>,
) -> ApiResult<ClaimOutcome> {
    let guard = hold(&state, &db)?;
    let opts = ClaimOpts {
        logic_id: body.logic_id,
        technique_id: body.technique_id,
        procedure_id: body.procedure_id,
        method: Some(body.method),
        confidence: body.confidence,
        evidence: body.evidence,
        visibility: body.visibility.unwrap_or(Audience::Private),
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.claim(opts).await }).await
}

async fn disposition(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<DispositionBody>,
) -> ApiResult<DispositionOutcome> {
    let guard = hold(&state, &db)?;
    let opts = DispositionOpts {
        logic_id: body.logic_id,
        verdict: body.verdict,
        method: Some(body.method),
        evidence: body.evidence,
        visibility: body.visibility.unwrap_or(Audience::Private),
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.disposition(opts).await }).await
}

async fn promote_claim(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<PromoteClaimBody>,
) -> ApiResult<PromoteClaimOutcome> {
    let guard = hold(&state, &db)?;
    let opts = PromoteClaimOpts {
        belief_id: body.belief_id,
        procedure_id: body.procedure_id,
        method: Some(body.method),
        confidence: body.confidence,
        evidence: body.evidence,
        visibility: body.visibility,
        reason: body.reason,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.promote_claim(opts).await }).await
}

async fn revise_disposition(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<ReviseDispositionBody>,
) -> ApiResult<ReviseDispositionOutcome> {
    let guard = hold(&state, &db)?;
    let opts = ReviseDispositionOpts {
        belief_id: body.belief_id,
        verdict: body.verdict,
        method: Some(body.method),
        evidence: body.evidence,
        visibility: body.visibility,
        reason: body.reason,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.revise_disposition(opts).await }).await
}

async fn record_finding(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<RecordFindingBody>,
) -> ApiResult<RecordFindingOutcome> {
    let guard = hold(&state, &db)?;
    let opts = RecordFindingOpts {
        procedure_id: body.procedure_id,
        hunt_id: body.hunt_id,
        fields: FindingFields {
            platform: body.platform,
            outcome: body.outcome,
            from: body.from,
            to: body.to,
            location: body.location,
            log_sources: body.log_sources,
            not_examined: body.not_examined,
            inconclusive_because: body.inconclusive_because,
        },
        method: Some(body.method),
        confidence: body.confidence,
        evidence: body.evidence,
        visibility: body.visibility.unwrap_or(Audience::Private),
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.record_finding(opts).await }).await
}

async fn revise_finding(
    _: CyberEnabled,
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<ReviseFindingBody>,
) -> ApiResult<ReviseFindingOutcome> {
    let guard = hold(&state, &db)?;
    let opts = ReviseFindingOpts {
        belief_id: body.belief_id,
        hunt_id: body.hunt_id,
        fields: FindingFields {
            platform: body.platform,
            outcome: body.outcome,
            from: body.from,
            to: body.to,
            location: body.location,
            log_sources: body.log_sources,
            not_examined: body.not_examined,
            inconclusive_because: body.inconclusive_because,
        },
        method: Some(body.method),
        confidence: body.confidence,
        evidence: body.evidence,
        visibility: body.visibility,
        reason: body.reason,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.revise_finding(opts).await }).await
}
