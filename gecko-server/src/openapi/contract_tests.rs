//! The committed `openapi.json` contract: drift against the code, conformance of real
//! serialized values to their schemas, and coverage of the served routes.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use gecko_runtime::config::{PendingConfig, TypedbMode};
use gecko_runtime::doctor::{CheckResult, DoctorReport, Status};
use gecko_runtime::{
    ActiveClaim, AnalyticReport, ConceptDoc, DetectionBasis, DetectionDetail, DetectionOutcome,
    DetectionRow, DetectionsOutcome, Disposition, EndReason, EndedClaim, PlatformCheckStatus,
    PlatformTelemetry, RequirementMet, RequirementReport, RuleClaimCell, RulePrecision, RuleStatus,
    RuleSummary, ScheduledEnding, SensorRef, TechniqueBrief, TechniqueRef, TechniqueTelemetry,
    TierCounts, VerdictCounts,
};
use gecko_runtime::{
    ActorClass, AssertOutcome, AssumptionView, Audience, BeliefCard, BeliefCardView,
    BeliefListOutcome, BeliefListRow, BeliefPage, BeliefRow, BeliefState, BlastDependent,
    BlastPreviewView, BlastRadiusPreview, BlastTarget, BlindAnalytic, Blinded, BlindedDetection,
    BlindedOutcome, BundleInfo, BundleKind, BundleListOutcome, BundleStatus, CallOutcome,
    CandidateResult, CheckOutcome, Citation, CitationTarget, CitedMessage, ClaimOutcome,
    ClaimProcedure, ClaimRef, ClaimReply, ConceptDetail, ConceptLink, ConceptListOutcome,
    ConceptRow, ConceptValue, ConnectionInfo, ContestOutcome, ContradictionView, CoverageGaps,
    CoverageGapsOutcome, DatabasesOutcome, DerivationEdge, DetectionVerdict, DispositionOutcome,
    DispositionReply, DomainEdge, DomainEdgePlayer, DownReport, DownStatus, DropOutcome,
    EndOutcome, EndedSuccessor, EndingView, ErrorCode, ErrorEnvelope, ExecutionFailure,
    ExecutionOutcome, FailureKind, FolderInfo, HttpMethod, IngestOutcome, IntervalView,
    LinkedBelief, LogSourceToAdd, Method, MissingLogSource, ModelFetchOutcome, ModelFetchStatus,
    NearDuplicateRow, NodeKind, ObservationDetail, ObservationListOutcome, ObservationPage,
    ObservationSummary, ObservationView, ObserveOutcome, Origin, OriginLink, PermissionReason,
    PlaybookDetail, PlaybookLifecycle, PlaybookListOutcome, PlaybookPermission,
    PlaybookPermissions, PlaybookSummary, PlaybookTimeout, Precision, PrecisionOutcome,
    PromoteClaimOutcome, PromoteClaimReply, ProvNode, ProvenanceOutcome, ProvenanceView,
    QueryOutcome, QueryPayload, RecallChunk, RecallOutcome, RecallRanking, RelatedBelief, Replaced,
    ReplacedView, RestsOnEdge, RestsOnOutcome, RetiredTechnique, RetractionView, RetrievalView,
    ReviseDispositionOutcome, ReviseDispositionReply, RunOutcome, RuntimeError, RuntimeEventView,
    SchemaInitOutcome, SchemaOutcome, SensorRow, Sensors, SensorsOutcome, SimilarBelief,
    SourceRecommendation, SourceRecommendationOutcome, SourceStep, StaleComponent, StatusOutcome,
    SubTechniqueCount, SurfacedView, SyncOkfOutcome, SyncResult, SyncSensorsOutcome,
    SyncStixOutcome, TacticCoverage, Tier, TypeCategory, UndermineRef, Undermined, UnderminedList,
    UndetectedTechnique, UnfixableClaim, UnfixableReason, UpReport, UpStatus, Verification,
    Watermark, WithdrawOutcome, WithdrawnKind,
};
use gecko_runtime::{
    AddedBelief, AddedCause, AnomalyListOutcome, AnomalyPage, AnomalyRow, AnomalyStatus,
    BeliefDiff, DiffOutcome, RemovedBelief, RemovedCause, TimelineEvent, TimelineOutcome,
    TimelinePage,
};
use gecko_runtime::{
    AllCounts, AttributedRef, FlowHead, FlowNext, FlowOtherTechnique, FlowOutcome, FlowReport,
    FlowStep, FlowTechnique, GivenAs, HeldReport, HeldTechnique, Link, LinkCounts,
    LoadedCollection, Matched, MatchedKind, Named, NamedBy, OtherCounts, OtherTechnique,
    PlatformCheck, RelatedProcedure, RelatedTechnique, RelatedThreatRow, RelatedUse, Relation,
    ReplySource, ReportCounts, ReportIndicator, ReportOther, ReportOtherTechnique, ReportOutcome,
    ReportRelatedTechnique, ReportStatement, ReportTechnique, ReportThreat, ReportVulnerability,
    ReportsOutcome, RowUse, RuleRef, Said, Says, SourceCounts, SourceReport, SourceReportRow,
    SourceReports, StepKind, StepRelated, Threat, ThreatBasis, ThreatClaim, ThreatCounts,
    ThreatObject, ThreatOutcome, ThreatProcedure, ThreatRef, ThreatReport, ThreatRow,
    ThreatSoftware, ThreatSource, ThreatTechnique, ThreatUse, Threats, ThreatsOutcome,
    ThroughCampaign, UsedBy, Via, When,
};
use gecko_runtime::{
    CellStatus, ClaimCell, ClaimsBasis, Matrix, MatrixBasis, MatrixCell, MatrixOutcome, MatrixRow,
    MatrixTactic, MatrixTotals, NavigatorFilters, NavigatorLayer, NavigatorLegendItem,
    NavigatorMetadata, NavigatorTechnique, NavigatorVersions, OverlayCounts, OverlayMatch,
    OverlaySummary, PlatformCell, ReferenceBasis, RetiredClaim, StatusCounts,
};
use gecko_runtime::{
    ConceptFile, EditableBundle, EditableBundlesOutcome, FilePreview, PermissionForecast,
    SavedFile, SyncForecast, SyncedConcept,
};
use gecko_runtime::{
    ConceptStatus, RunBelief, RunConcept, RunContradiction, RunCounts, RunDetail, RunEnding,
    RunEpisode, RunFacts, RunListOutcome, RunPage, RunRestsOn, RunRetrieval, RunRow, RunView,
    RunWithdrawal, Section,
};
use gecko_runtime::{
    EdgeClaim, GraphEdge, GraphNode, NeighborhoodBasis, NeighborhoodOutcome, StixCatalogOutcome,
    StixKind, StixRow, Truncation,
};
use gecko_runtime::{
    Finding, FindingHunt, FindingOutcome, Findings, FindingsBasis, FindingsOutcome, HuntShown,
    OtherWays, ProcedureClaim, ProcedureRow, Procedures, ProceduresBasis, ProceduresOutcome,
    RecordFindingOutcome, RecordFindingReply, ReviseFindingOutcome, ReviseFindingReply,
    SensorCheck, WithoutFindings,
};
use gecko_runtime::{
    IntelSourceRow, IntelSourcesOutcome, Listed, Marking, OnlyHere, Recognised, RemoveIntelOutcome,
    RetiredId, SyncIntelOutcome,
};
use gecko_runtime::{
    MapPlatform, MapRule, MapStart, MapTechnique, ReachCounts, TelemetryMap, TelemetryMapOutcome,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::error::{ApiError, ApiErrorBody, ApiErrorDetail, ServerErrorCode};
use crate::jobs::{JobEvent, JobFrame, JobId, JobKind, JobRecord, JobResult, JobState, JobStatus};
use crate::locks::{Conflict, HoldKind, Holder};
use crate::routes::check::{CheckBody, CheckList, ConfiguredCheck};
use crate::routes::cyber::{
    ClaimBody, DispositionBody, PromoteClaimBody, RecordFindingBody, ReviseDispositionBody,
    ReviseFindingBody,
};
use crate::routes::editor::ConceptFileBody;
use crate::routes::jobs::JobList;
use crate::routes::memory_read::RecallBody;
use crate::routes::memory_write::{
    AnomalyBody, BeliefBody, EndBody, EpisodeBody, IngestBody, RestsOnBody, WithdrawBody,
};
use crate::routes::playbooks::PermissionBody;
use crate::routes::query::QueryBody;
use crate::routes::run::RunBody;
use crate::routes::sync::{IntelSyncBody, OkfSyncBody, SensorsSyncBody, StixSyncBody};
use crate::routes::system::Health;
use crate::{openapi, registered_routes};

const OPENAPI_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json");
const COMPONENTS_PATH: &str = "#/components/schemas/";

#[test]
fn committed_openapi_matches_the_code() {
    let generated = openapi().to_pretty_json();
    if std::env::var_os("UPDATE_OPENAPI").is_some_and(|v| v == "1") {
        assert!(
            std::env::var_os("CI").is_none(),
            "UPDATE_OPENAPI=1 rewrites openapi.json instead of checking it, so CI \
             refuses it; run `just openapi` locally and commit the result"
        );
        std::fs::write(OPENAPI_PATH, &generated).expect("write openapi.json");
        return;
    }
    let committed = match std::fs::read_to_string(OPENAPI_PATH) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("cannot read {OPENAPI_PATH}: {e}"),
    };
    assert!(
        committed == generated,
        "gecko-server/openapi.json is out of date with the code; run `just openapi` \
         and commit the result"
    );
}

/// The document's components, each object schema closed.
fn components() -> serde_json::Map<String, Value> {
    let mut all = openapi().as_json()["components"]["schemas"]
        .as_object()
        .expect("components.schemas is an object")
        .clone();
    for schema in all.values_mut() {
        close(schema);
    }
    all
}

/// Adds `unevaluatedProperties: false` to an object schema that leaves undeclared
/// keys open, so a serialized key the schema does not name fails validation. It
/// composes with `oneOf` and flattened properties: keys a matching branch declares
/// count as evaluated.
fn close(schema: &mut Value) {
    let Some(map) = schema.as_object_mut() else {
        return;
    };
    let branch_declares = |key: &str| {
        map.get(key)
            .and_then(Value::as_array)
            .is_some_and(|branches| branches.iter().any(|b| b.get("properties").is_some()))
    };
    let object =
        map.contains_key("properties") || branch_declares("oneOf") || branch_declares("anyOf");
    if object && !map.contains_key("additionalProperties") {
        map.insert("unevaluatedProperties".into(), Value::Bool(false));
    }
}

/// A validator for the component `name`, draft 2020-12, formats checked, with no
/// remote reference resolution.
fn validator(components: &serde_json::Map<String, Value>, name: &str) -> jsonschema::Validator {
    assert!(components.contains_key(name), "no component named `{name}`");
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("{COMPONENTS_PATH}{name}"),
        "components": { "schemas": components },
    });
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .build(&schema)
        .unwrap_or_else(|e| panic!("the schema of `{name}` does not compile: {e}"))
}

fn errors(validator: &jsonschema::Validator, value: &Value) -> Vec<String> {
    validator
        .iter_errors(value)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().expect("an RFC 3339 instant")
}

fn v<T: Serialize>(value: T) -> Value {
    serde_json::to_value(value).expect("a fixture serializes")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn envelope(e: ApiError) -> Value {
    v(ApiErrorBody {
        error: ApiErrorDetail {
            code: e.code,
            field: e.field,
            message: e.message,
            details: e.details,
        },
    })
}

fn playbook(concept: &str, timeout: PlaybookTimeout) -> PlaybookSummary {
    PlaybookSummary {
        concept_id: concept.to_string(),
        title: Some("Hello".into()),
        description: Some("Says hello".into()),
        okf_status: Some("experimental".into()),
        superseded_by: strings(&["playbooks/z"]),
        stale_after: Some(at("2026-12-01T00:00:00Z")),
        is_stale: true,
        bundles: strings(&["hello"]),
        scopes: strings(&["mem:derive", "mem:recall"]),
        timeout,
    }
}

fn playbook_permissions() -> Vec<PlaybookPermission> {
    vec![
        PlaybookPermission {
            scope: "mem:assert".into(),
            allowed: false,
            description: Some("Write a new belief".into()),
            reason: None,
            connection: None,
            folder: None,
            review: None,
        },
        PlaybookPermission {
            scope: "other:thing".into(),
            allowed: true,
            description: None,
            reason: None,
            connection: None,
            folder: None,
            review: None,
        },
        PlaybookPermission {
            scope: "http:model".into(),
            allowed: false,
            description: None,
            reason: Some(PermissionReason::Changed),
            connection: Some(ConnectionInfo {
                url: "http://127.0.0.1:11434/v1/".into(),
                description: Some("A local model".into()),
                methods: [HttpMethod::Get, HttpMethod::Post].into(),
                headers: [("x-org".to_string(), "me".to_string())].into(),
                evidence: false,
                key: true,
            }),
            folder: None,
            review: Some("sha256:00".into()),
        },
        PlaybookPermission {
            scope: "http:gone".into(),
            allowed: false,
            description: None,
            reason: Some(PermissionReason::NoConnection),
            connection: None,
            folder: None,
            review: None,
        },
        PlaybookPermission {
            scope: "files:notes".into(),
            allowed: true,
            description: None,
            reason: None,
            connection: None,
            folder: Some(FolderInfo {
                path: "/home/ada/notes".into(),
                description: Some("Daily notes".into()),
                evidence: true,
            }),
            review: Some("sha256:01".into()),
        },
        PlaybookPermission {
            scope: "files:gone".into(),
            allowed: false,
            description: None,
            reason: Some(PermissionReason::NoFolder),
            connection: None,
            folder: None,
            review: None,
        },
    ]
}

fn playbooks() -> Vec<PlaybookSummary> {
    vec![
        playbook("playbooks/a", PlaybookTimeout::Default),
        playbook("playbooks/b", PlaybookTimeout::Valid(30_000)),
        playbook(
            "playbooks/c",
            PlaybookTimeout::Invalid("not a number".into()),
        ),
        PlaybookSummary {
            title: None,
            description: None,
            okf_status: None,
            superseded_by: Vec::new(),
            stale_after: None,
            is_stale: false,
            bundles: Vec::new(),
            scopes: Vec::new(),
            ..playbook("playbooks/d", PlaybookTimeout::Default)
        },
    ]
}

fn bundle_info(name: &str) -> BundleInfo {
    BundleInfo {
        name: name.to_string(),
        path: Some("/bundles/hello".into()),
        title: Some("Hello".into()),
        description: Some("Says hello".into()),
        okf_version: Some("0.3".into()),
        okf_license: Some("CC-BY-4.0".into()),
        synced_at: Some(at("2026-12-01T10:00:00Z")),
        live_concepts: 4,
        retired_concepts: 1,
    }
}

fn bundle_infos() -> Vec<BundleInfo> {
    vec![
        bundle_info("hello"),
        BundleInfo {
            name: "bare".into(),
            path: None,
            title: None,
            description: None,
            okf_version: None,
            okf_license: None,
            synced_at: None,
            live_concepts: 0,
            retired_concepts: 0,
        },
    ]
}

fn concept_row(id: &str) -> ConceptRow {
    ConceptRow {
        concept_id: id.to_string(),
        entity_type: "concept".into(),
        concept_type: Some("playbook".into()),
        title: Some("Hello".into()),
        description: Some("Says hello".into()),
        bundles: strings(&["hello"]),
        tags: strings(&["demo", "greeting"]),
        trust_tier: Some("human-reviewed".into()),
        okf_status: Some("experimental".into()),
        stale_after: Some(at("2026-12-01T00:00:00Z")),
        is_stale: true,
        has_program: true,
        retired_at: Some(at("2026-12-02T00:00:00Z")),
    }
}

fn concept_rows() -> Vec<ConceptRow> {
    vec![
        concept_row("playbooks/a"),
        ConceptRow {
            entity_type: "attack-pattern".into(),
            concept_type: None,
            title: None,
            description: None,
            bundles: Vec::new(),
            tags: Vec::new(),
            trust_tier: None,
            okf_status: None,
            stale_after: None,
            is_stale: false,
            has_program: false,
            retired_at: None,
            ..concept_row("attack-pattern--1")
        },
    ]
}

fn citations() -> Vec<Citation> {
    vec![
        Citation {
            target: CitationTarget::Concept("concepts/b".into()),
            source_id: Some("src-1".into()),
            source_title: Some("A source".into()),
            source_author: Some("alice".into()),
            usage_count: Some(3),
            source_last_modified: Some(at("2026-11-01T00:00:00Z")),
            usage_window_from: Some(at("2026-10-01T00:00:00Z")),
            usage_window_to: Some(at("2026-11-01T00:00:00Z")),
            link_text: Some("see B".into()),
        },
        Citation {
            target: CitationTarget::External("https://example.invalid/doc".into()),
            source_id: None,
            source_title: None,
            source_author: None,
            usage_count: None,
            source_last_modified: None,
            usage_window_from: None,
            usage_window_to: None,
            link_text: None,
        },
    ]
}

fn concept_links() -> Vec<ConceptLink> {
    vec![
        ConceptLink {
            concept_id: "concepts/b".into(),
            link_text: Some("see B".into()),
        },
        ConceptLink {
            concept_id: "concepts/c".into(),
            link_text: None,
        },
    ]
}

fn linked_beliefs() -> Vec<LinkedBelief> {
    belief_rows()
        .into_iter()
        .map(|belief| LinkedBelief {
            belief,
            relations: strings(&["detection-claim", "source-link"]),
        })
        .collect()
}

/// A concept detail with every field filled, its metadata a parsed object.
fn concept_detail() -> ConceptDetail {
    let mut metadata = serde_json::Map::new();
    metadata.insert("owner".into(), json!("alice"));
    metadata.insert("review".into(), json!({"every": 30}));
    ConceptDetail {
        database: "gecko_example".into(),
        actor: "alice".into(),
        row: concept_row("playbooks/a"),
        body: Some("# Hello".into()),
        code_blocks: strings(&["console.log('hi')", "return 1"]),
        program: Some("console.log('hi')".into()),
        engine: Some("js".into()),
        scopes: strings(&["mem:derive", "mem:recall"]),
        resource_uri: Some("okf://hello/playbooks/a".into()),
        timestamp: Some(at("2026-11-30T00:00:00Z")),
        synced_at: Some(at("2026-12-01T10:00:00Z")),
        file_hash: Some("ab".repeat(32)),
        generated_by: Some("alice".into()),
        timeout: PlaybookTimeout::Valid(30_000),
        metadata: Some(metadata),
        metadata_raw: None,
        verifications: vec![Verification {
            verified_by: "bob".into(),
            verified_at: at("2026-12-01T12:00:00Z"),
        }],
        superseded_by: strings(&["playbooks/b"]),
        supersedes: strings(&["playbooks/old"]),
        supersedes_truncated: false,
        citations: citations(),
        cited_by: strings(&["concepts/d"]),
        cited_by_truncated: true,
        links_out: concept_links(),
        links_in: concept_links(),
        links_in_truncated: true,
        parents: strings(&["playbooks"]),
        children: strings(&["playbooks/a/child"]),
        children_truncated: false,
        linked_beliefs: linked_beliefs(),
        linked_beliefs_truncated: true,
    }
}

fn concept_details() -> Vec<ConceptDetail> {
    let raw = ConceptDetail {
        timeout: PlaybookTimeout::Invalid("not a number".into()),
        metadata: None,
        metadata_raw: Some("[1, 2]".into()),
        linked_beliefs: Vec::new(),
        linked_beliefs_truncated: false,
        ..concept_detail()
    };
    let bare = ConceptDetail {
        database: "gecko_example".into(),
        actor: "bob".into(),
        row: concept_rows().remove(1),
        body: None,
        code_blocks: Vec::new(),
        program: None,
        engine: None,
        scopes: Vec::new(),
        resource_uri: None,
        timestamp: None,
        synced_at: None,
        file_hash: None,
        generated_by: None,
        timeout: PlaybookTimeout::Default,
        metadata: None,
        metadata_raw: None,
        verifications: Vec::new(),
        superseded_by: Vec::new(),
        supersedes: Vec::new(),
        supersedes_truncated: false,
        citations: Vec::new(),
        cited_by: Vec::new(),
        cited_by_truncated: false,
        links_out: Vec::new(),
        links_in: Vec::new(),
        links_in_truncated: false,
        parents: Vec::new(),
        children: Vec::new(),
        children_truncated: false,
        linked_beliefs: Vec::new(),
        linked_beliefs_truncated: false,
    };
    vec![concept_detail(), raw, bare]
}

fn belief_rows() -> Vec<BeliefRow> {
    let row = |id: &str, state, method: Method, visibility| BeliefRow {
        id: id.to_string(),
        text: Some("The sky is blue".into()),
        method,
        entrenchment: method.tier(),
        confidence: Some(0.75),
        visibility,
        owners: strings(&["alice"]),
        recorded_from: Some(at("2026-12-01T10:00:00Z")),
        state,
        holds_now: true,
        contested: false,
    };
    let (human, tool, llm) = (
        Method::HumanAssertion,
        Method::ExternalTool,
        Method::LlmSynthesis,
    );
    vec![
        row("b-1", BeliefState::Asserted, human, Audience::Private),
        row("b-2", BeliefState::Retracted, tool, Audience::Team),
        row("b-3", BeliefState::Superseded, llm, Audience::Team),
        BeliefRow {
            text: None,
            confidence: None,
            recorded_from: None,
            contested: true,
            holds_now: false,
            ..row("b-4", BeliefState::Asserted, llm, Audience::Private)
        },
    ]
}

/// A list row with each reading of its support.
fn belief_list_rows() -> Vec<BeliefListRow> {
    let supports = [
        (Some(true), None),
        (Some(false), Some(Undermined::Refuted)),
        (Some(false), Some(Undermined::Expired)),
        (None, None),
    ];
    belief_rows()
        .into_iter()
        .zip(supports)
        .map(|(row, (supported, undermined))| BeliefListRow {
            messages: supported.map(|_| {
                vec![CitedMessage {
                    id: "mem/ep/1".into(),
                    text: "ana: it rained".into(),
                    event_time: at("2026-01-02T03:04:05Z"),
                }]
            }),
            other_sources: supported.map(|_| 1),
            row,
            supported,
            undermined,
        })
        .collect()
}

fn timeline_events() -> Vec<TimelineEvent> {
    let withdrawal = |edge_kind| TimelineEvent::Withdrawal {
        edge_id: "mem/edge/2".into(),
        edge_kind,
        beliefs: strings(&["b-3"]),
        reason: None,
        actor: "alice".into(),
        run_id: None,
        created_at: at("2026-12-02T10:00:00Z"),
    };
    let mut events = vec![
        TimelineEvent::End {
            edge_id: "mem/edge/1".into(),
            belief: "b-3".into(),
            successor: Some("b-4".into()),
            effective_at: Some(at("2026-12-02T09:00:00Z")),
            same_claim: false,
            reason: Some("moved".into()),
            actor: "alice".into(),
            run_id: Some("run-1".into()),
            created_at: at("2026-12-02T10:00:00Z"),
        },
        TimelineEvent::End {
            edge_id: "mem/edge/3".into(),
            belief: "b-2".into(),
            successor: None,
            effective_at: None,
            same_claim: false,
            reason: None,
            actor: "alice".into(),
            run_id: None,
            created_at: at("2026-12-01T10:00:00Z"),
        },
    ];
    events.extend(WithdrawnKind::ALL.map(withdrawal));
    events
}

fn added_beliefs() -> Vec<AddedBelief> {
    let rows = belief_rows();
    vec![
        AddedBelief {
            row: rows[0].clone(),
            cause: AddedCause::Learned,
        },
        AddedBelief {
            row: rows[2].clone(),
            cause: AddedCause::Restored,
        },
        AddedBelief {
            row: rows[3].clone(),
            cause: AddedCause::BecameEffective,
        },
    ]
}

fn removed_beliefs() -> Vec<RemovedBelief> {
    let rows = belief_rows();
    [
        RemovedCause::Superseded,
        RemovedCause::Retracted,
        RemovedCause::Expired,
    ]
    .into_iter()
    .zip(rows.into_iter().skip(1))
    .map(|(cause, row)| RemovedBelief { row, cause })
    .collect()
}

fn anomaly_rows() -> Vec<AnomalyRow> {
    let rows = belief_rows();
    let active = AnomalyRow {
        id: "a-3".into(),
        edge_id: "mem/edge/3".into(),
        status: AnomalyStatus::Active,
        created_at: at("2026-12-02T10:00:00Z"),
        run_id: Some("run-1".into()),
        blast_radius_size: Some(4),
        claims: rows[..2].to_vec(),
    };
    let closed = |id: &str, status| AnomalyRow {
        id: id.into(),
        status,
        run_id: None,
        blast_radius_size: None,
        claims: rows[2..].to_vec(),
        ..active.clone()
    };
    vec![
        active.clone(),
        closed("a-2", AnomalyStatus::Resolved),
        closed("a-1", AnomalyStatus::Dismissed),
    ]
}

fn interval() -> IntervalView {
    IntervalView {
        valid_from: at("2026-12-01T10:00:00Z"),
        valid_to: Some(at("2026-12-02T10:00:00Z")),
        recorded_from: at("2026-12-01T10:00:01Z"),
        recorded_to: Some(at("2026-12-02T10:00:01Z")),
    }
}

fn endings() -> Vec<EndingView> {
    let full = EndingView {
        edge_id: "mem/edge/1".into(),
        ender: "alice".into(),
        at: at("2026-12-02T10:00:00Z"),
        run_id: "run-1".into(),
        reason: Some("wrong".into()),
        effective_at: Some(at("2026-12-02T09:00:00Z")),
        successor: Some("b-2".into()),
        same_claim: false,
    };
    let bare = EndingView {
        reason: None,
        effective_at: None,
        successor: None,
        ..full.clone()
    };
    vec![full, bare]
}

fn replaced_views() -> Vec<ReplacedView> {
    let full = ReplacedView {
        edge_id: "mem/edge/0".into(),
        id: "b-0".into(),
        at: at("2026-12-01T09:00:00Z"),
        reason: Some("corrected".into()),
        effective_at: Some(at("2026-12-01T08:00:00Z")),
        same_claim: true,
    };
    let bare = ReplacedView {
        reason: None,
        effective_at: None,
        ..full.clone()
    };
    vec![full, bare]
}

fn assumptions() -> Vec<AssumptionView> {
    let full = AssumptionView {
        edge_id: "mem/edge/7".into(),
        id: "b-7".into(),
        declarer: Some("alice".into()),
        created_at: at("2026-12-01T09:00:00Z"),
    };
    let bare = AssumptionView {
        declarer: None,
        ..full.clone()
    };
    vec![full, bare]
}

fn contradiction() -> ContradictionView {
    ContradictionView {
        anomaly: "a-1".into(),
        edge_id: "mem/edge/4".into(),
        created_at: at("2026-12-01T11:00:00Z"),
        peers: strings(&["b-9"]),
    }
}

fn player() -> DomainEdgePlayer {
    DomainEdgePlayer {
        type_label: "technique".into(),
        fields: BTreeMap::from([("attack-id".to_string(), json!("T1059"))]),
    }
}

fn domain_edge() -> DomainEdge {
    DomainEdge {
        relation: "detects".into(),
        belief_role: "claim".into(),
        attrs: BTreeMap::from([("confidence".to_string(), json!(0.9))]),
        players: BTreeMap::from([("technique".to_string(), vec![player()])]),
    }
}

fn cards() -> Vec<BeliefCardView> {
    let mut rows = belief_list_rows();
    let (second, last) = (rows.remove(1), rows.remove(2));
    let bare = BeliefCardView {
        row: last.row,
        supported: last.supported,
        undermined: last.undermined,
        intervals: Vec::new(),
        ending: None,
        replaces: Vec::new(),
        rests_on: Vec::new(),
        contradictions: Vec::new(),
        retrieval_provenance: None,
        domain_edges: Vec::new(),
    };
    let full = BeliefCardView {
        row: second.row,
        supported: second.supported,
        undermined: second.undermined,
        intervals: vec![interval()],
        ending: endings().into_iter().next(),
        replaces: replaced_views(),
        rests_on: assumptions(),
        contradictions: vec![contradiction()],
        retrieval_provenance: Some("recalled 3, used 1".into()),
        domain_edges: vec![domain_edge()],
    };
    vec![full, bare]
}

/// A receipt of each outcome, a check's and a call's.
fn observations() -> Vec<ObservationSummary> {
    CallOutcome::ALL
        .into_iter()
        .map(|outcome| ObservationSummary {
            id: "mem/obs/1".into(),
            extension: "gecko".into(),
            function: "check".into(),
            outcome,
            args_digest: "ab".repeat(32),
            result_digest: "cd".repeat(32),
            result_size: 12,
            summary: json!({"name": "unit", "exit_code": 0, "timed_out": false}),
            owner: "alice".into(),
            run_id: "run-1".into(),
            created_at: at("2026-12-01T10:00:00Z"),
        })
        .collect()
}

fn current_procedure() -> ClaimProcedure {
    ClaimProcedure {
        concept_id: "procedures/schtasks-remote".into(),
        title: Some("Remote scheduled task".into()),
        retired: false,
        definition_changed: false,
    }
}

fn retired_procedure() -> ClaimProcedure {
    ClaimProcedure {
        title: None,
        retired: true,
        definition_changed: true,
        ..current_procedure()
    }
}

/// What an ending undermined: listed, more than listed, and unread.
fn undermined_lists() -> Vec<UnderminedList> {
    vec![
        UnderminedList {
            undermined: Some(
                Undermined::ALL
                    .map(|undermined| UndermineRef {
                        id: "b-2".into(),
                        undermined,
                    })
                    .to_vec(),
            ),
            undermined_more: true,
            undermined_error: None,
        },
        UnderminedList {
            undermined: None,
            undermined_more: false,
            undermined_error: Some("the read failed".into()),
        },
    ]
}

fn blast_target() -> BlastTarget {
    BlastTarget {
        id: "b-1".into(),
        method: Method::ExternalTool,
        entrenchment: Tier::ToolDerived,
        holds_now: true,
        state: BeliefState::Asserted,
    }
}

fn blast_dependent() -> BlastDependent {
    BlastDependent {
        id: "b-2".into(),
        text: Some("Rests on b-1".into()),
        method: Method::LlmSynthesis,
        entrenchment: Tier::Llm,
        owners: strings(&["alice"]),
        visibility: Audience::Team,
    }
}

fn prov_nodes() -> Vec<ProvNode> {
    vec![
        ProvNode {
            id: "b-1".into(),
            kind: NodeKind::Belief,
            text: Some("A belief".into()),
            state: Some(BeliefState::Superseded),
            holds_now: Some(false),
            observation: None,
        },
        ProvNode {
            id: "e-1".into(),
            kind: NodeKind::Episode,
            text: Some("An episode".into()),
            state: None,
            holds_now: None,
            observation: None,
        },
        ProvNode {
            id: "mem/obs/1".into(),
            kind: NodeKind::Observation,
            text: None,
            state: None,
            holds_now: None,
            observation: observations().pop(),
        },
    ]
}

fn derivation() -> DerivationEdge {
    DerivationEdge {
        derived: "b-1".into(),
        sources: strings(&["e-1"]),
        method: Method::LlmSynthesis,
        confidence: Some(0.5),
    }
}

fn origins() -> Vec<Origin> {
    vec![
        Origin::DocRun {
            run_id: "run-1".into(),
        },
        Origin::Concept {
            concept_id: "playbooks/hello".into(),
        },
        Origin::ExternalResource {
            target_url: "https://example.com/report".into(),
        },
    ]
}

fn origin_link() -> OriginLink {
    OriginLink {
        memory: "e-1".into(),
        origin: origins().remove(0),
        kind: Some("observed".into()),
    }
}

fn run_facts() -> Vec<RunFacts> {
    let full = |class| RunFacts {
        run_id: "01J00000000000000000000000".into(),
        started_at: Some(at("2026-12-01T10:00:00Z")),
        actor: Some("alice".into()),
        actor_class: Some(class),
        kind: Some("executable-doc".into()),
        concept_id: Some("playbooks/hello".into()),
        tools: strings(&["assert", "recall"]),
    };
    let mut facts: Vec<RunFacts> = ActorClass::ALL.into_iter().map(full).collect();
    facts.push(RunFacts {
        run_id: "bare-run".into(),
        started_at: None,
        actor: None,
        actor_class: None,
        kind: None,
        concept_id: None,
        tools: Vec::new(),
    });
    facts
}

fn run_counts() -> RunCounts {
    RunCounts {
        beliefs: 3,
        episodes: 1,
        observations: 1,
        contradictions: 1,
        rests_on: 1,
        ended: 2,
        withdrawals: 1,
        retrievals: 2,
    }
}

fn run_concepts() -> Vec<RunConcept> {
    vec![
        RunConcept {
            id: "playbooks/hello".into(),
            status: ConceptStatus::Retired,
            title: Some("Hello".into()),
            retired_at: Some(at("2026-12-02T10:00:00Z")),
        },
        RunConcept {
            id: "playbooks/gone".into(),
            status: ConceptStatus::Missing,
            title: None,
            retired_at: None,
        },
    ]
}

fn run_belief() -> RunBelief {
    RunBelief {
        row: belief_rows().remove(0),
        domain_edges: vec![domain_edge()],
    }
}

fn run_episode() -> RunEpisode {
    RunEpisode {
        id: "mem/ep/1".into(),
        title: Some("seen".into()),
        event_time: Some(at("2026-12-01T10:00:00Z")),
        ingest_time: None,
    }
}

fn run_retrieval() -> RunRetrieval {
    RunRetrieval {
        event_time: Some(at("2026-12-01T10:00:00Z")),
        method: Some("semantic".into()),
        candidate_count: None,
        surfaced: vec![surfaced()],
        informed: strings(&["b-1"]),
    }
}

fn run_endings() -> Vec<RunEnding> {
    let full = RunEnding {
        edge_id: "mem/edge/1".into(),
        belief: belief_rows().remove(0),
        successor: Some("b-2".into()),
        effective_at: Some(at("2026-12-01T10:30:00Z")),
        reason: Some("revised".into()),
        ender: "alice".into(),
        created_at: at("2026-12-01T11:00:00Z"),
        withdrawn: false,
    };
    let bare = RunEnding {
        successor: None,
        effective_at: None,
        reason: None,
        withdrawn: true,
        ..full.clone()
    };
    vec![full, bare]
}

fn run_rests_on() -> Vec<RunRestsOn> {
    let full = RunRestsOn {
        edge_id: "mem/edge/7".into(),
        resting: "b-1".into(),
        assumption: "b-2".into(),
        declarer: Some("alice".into()),
        created_at: at("2026-12-01T12:00:00Z"),
        withdrawn: false,
    };
    let bare = RunRestsOn {
        declarer: None,
        withdrawn: true,
        ..full.clone()
    };
    vec![full, bare]
}

fn run_contradictions() -> Vec<RunContradiction> {
    let full = RunContradiction {
        anomaly: "mem/anom/1".into(),
        edge_id: "mem/edge/4".into(),
        claims: strings(&["b-1", "b-2"]),
        created_at: at("2026-12-01T12:00:00Z"),
        withdrawn: false,
    };
    let withdrawn = RunContradiction {
        withdrawn: true,
        ..full.clone()
    };
    vec![full, withdrawn]
}

fn run_withdrawals() -> Vec<RunWithdrawal> {
    let of = |edge_kind, reason: Option<&str>| RunWithdrawal {
        edge_id: "mem/edge/2".into(),
        edge_kind,
        beliefs: strings(&["b-1"]),
        reason: reason.map(str::to_string),
        actor: "alice".into(),
        created_at: at("2026-12-01T12:00:00Z"),
    };
    let mut all = WithdrawnKind::ALL.map(|kind| of(kind, None)).to_vec();
    all[0].reason = Some("a mistake".into());
    all
}

/// A run page with `revoked` off.
fn run_view(revoked: &[&str]) -> RunView {
    fn section<T>(items: Vec<T>) -> Section<T> {
        Section {
            items,
            has_more: false,
        }
    }
    RunView {
        facts: run_facts().remove(0),
        concept: run_concepts().pop(),
        revoked_scopes: revoked.iter().map(|s| s.to_string()).collect(),
        beliefs: Section {
            items: vec![run_belief()],
            has_more: true,
        },
        episodes: section(vec![run_episode()]),
        observations: section(observations()),
        contradictions: section(run_contradictions()),
        rests_on: section(run_rests_on()),
        ended: section(run_endings()),
        withdrawals: section(run_withdrawals()),
        retrievals: section(vec![run_retrieval()]),
    }
}

fn surfaced() -> SurfacedView {
    SurfacedView {
        id: "e-1".into(),
        similarity: Some(0.82),
        was_used: true,
    }
}

fn retrieval() -> RetrievalView {
    RetrievalView {
        synthesized: "b-1".into(),
        method: Some("semantic".into()),
        candidate_count: Some(12),
        surfaced: vec![surfaced()],
    }
}

fn chunk() -> RecallChunk {
    RecallChunk {
        id: "e-1".into(),
        text: "An episode".into(),
        score: 0.5,
        matched_identifiers: vec!["REP44".into()],
    }
}

fn concept_values() -> Vec<ConceptValue> {
    vec![
        ConceptValue::Entity {
            type_label: "concept".into(),
            iid: "0x1e00000000000000000000".into(),
        },
        ConceptValue::Relation {
            type_label: "links-to".into(),
            iid: "0x1f00000000000000000000".into(),
        },
        ConceptValue::Attribute {
            type_label: "title".into(),
            value: json!("Hello"),
        },
        ConceptValue::Value { value: json!(42) },
        ConceptValue::Type {
            category: TypeCategory::Entity,
            label: "concept".into(),
        },
    ]
}

fn check(name: &str, status: Status) -> CheckResult {
    CheckResult {
        name: name.into(),
        status,
        detail: "checked".into(),
        fix: Some("run `gecko up`".into()),
    }
}

fn missing_log_source() -> MissingLogSource {
    MissingLogSource {
        log_source: "sysmon".into(),
        data_components: strings(&["process-creation"]),
    }
}

fn blind_analytic() -> BlindAnalytic {
    BlindAnalytic {
        platform: "windows".into(),
        analytic: Some("AN0001".into()),
        no_log_sources: false,
        missing: vec![missing_log_source()],
    }
}

fn blinded_detection() -> BlindedDetection {
    BlindedDetection {
        concept_id: "detections/x".into(),
        technique: Some("T1059".into()),
        technique_concept_id: "attack/T1059".into(),
        blind_platforms: vec![blind_analytic()],
        unassessed_platforms: strings(&["linux"]),
        retired: Some(RetiredTechnique {
            retired_technique: "T1086".into(),
            replaced_by: Some("T1059.001".into()),
        }),
    }
}

/// `detail`'s document: every field but the database, the actor and the linked
/// beliefs.
fn concept_doc(detail: ConceptDetail) -> ConceptDoc {
    ConceptDoc {
        row: detail.row,
        body: detail.body,
        code_blocks: detail.code_blocks,
        program: detail.program,
        engine: detail.engine,
        scopes: detail.scopes,
        resource_uri: detail.resource_uri,
        timestamp: detail.timestamp,
        synced_at: detail.synced_at,
        file_hash: detail.file_hash,
        generated_by: detail.generated_by,
        timeout: detail.timeout,
        metadata: detail.metadata,
        metadata_raw: detail.metadata_raw,
        verifications: detail.verifications,
        superseded_by: detail.superseded_by,
        supersedes: detail.supersedes,
        supersedes_truncated: detail.supersedes_truncated,
        citations: detail.citations,
        cited_by: detail.cited_by,
        cited_by_truncated: detail.cited_by_truncated,
        links_out: detail.links_out,
        links_in: detail.links_in,
        links_in_truncated: detail.links_in_truncated,
        parents: detail.parents,
        children: detail.children,
        children_truncated: detail.children_truncated,
    }
}

/// The detections workbench components: every variant of each enum and both sides
/// of each optional field.
fn detections_fixtures(add: &mut impl FnMut(&'static str, Value)) {
    for status in [
        RuleStatus::Unmapped,
        RuleStatus::Covered,
        RuleStatus::Blind,
        RuleStatus::Unassessed,
    ] {
        add("RuleStatus", v(status));
    }
    for reason in [
        EndReason::Retracted,
        EndReason::Superseded,
        EndReason::Expired,
    ] {
        add("EndReason", v(reason));
    }
    for status in [
        PlatformCheckStatus::Covered,
        PlatformCheckStatus::Blind,
        PlatformCheckStatus::Unassessed,
    ] {
        add("PlatformCheckStatus", v(status));
    }
    let basis = DetectionBasis {
        claims: ClaimsBasis::AsRecorded,
        verdicts: ClaimsBasis::AsRecorded,
        documents: ReferenceBasis::Current,
        attack: ReferenceBasis::Current,
        sensors: ReferenceBasis::Current,
    };
    add("DetectionBasis", v(basis));
    let counts = |true_positives, false_positives, benign_true, precision| VerdictCounts {
        true_positives,
        false_positives,
        benign_true,
        precision,
    };
    add("VerdictCounts", v(counts(3, 1, 1, Some(0.75))));
    add("VerdictCounts", v(counts(0, 0, 2, None)));
    let human = TierCounts {
        entrenchment: Tier::UserStated,
        counts: counts(2, 0, 0, Some(1.0)),
    };
    let agents = TierCounts {
        entrenchment: Tier::Llm,
        counts: counts(1, 1, 1, Some(0.5)),
    };
    add("TierCounts", v(human.clone()));
    add("TierCounts", v(agents.clone()));
    let precision = RulePrecision {
        totals: counts(3, 1, 1, Some(0.75)),
        human_verified: counts(2, 0, 0, Some(1.0)),
        not_human_verified: counts(1, 1, 1, Some(0.5)),
        by_entrenchment: vec![human, agents],
    };
    add("RulePrecision", v(precision.clone()));
    let no_precision = RulePrecision {
        totals: counts(0, 0, 2, None),
        human_verified: VerdictCounts::default(),
        not_human_verified: counts(0, 0, 2, None),
        by_entrenchment: vec![TierCounts {
            entrenchment: Tier::Llm,
            counts: counts(0, 0, 2, None),
        }],
    };
    add("RulePrecision", v(no_precision.clone()));
    let cell = RuleClaimCell {
        belief_id: "mem/bel/1".into(),
        technique: "stix/attack-pattern/t1059-001".into(),
        entrenchment: Tier::UserStated,
        confidence: Some(0.9),
    };
    add("RuleClaimCell", v(cell.clone()));
    add(
        "RuleClaimCell",
        v(RuleClaimCell {
            confidence: None,
            ..cell.clone()
        }),
    );
    let brief = TechniqueBrief {
        concept_id: "stix/attack-pattern/t1059-001".into(),
        attack_id: Some("T1059.001".into()),
    };
    add("TechniqueBrief", v(brief.clone()));
    add(
        "TechniqueBrief",
        v(TechniqueBrief {
            attack_id: None,
            ..brief.clone()
        }),
    );
    let summary = RuleSummary {
        status: RuleStatus::Covered,
        techniques: vec![brief],
        claim_count: 1,
        strongest: Some(cell),
        human_verified: true,
        precision: precision.clone(),
    };
    let bare_summary = RuleSummary {
        status: RuleStatus::Unmapped,
        techniques: vec![],
        claim_count: 0,
        strongest: None,
        human_verified: false,
        precision: no_precision.clone(),
    };
    let rows = vec![
        DetectionRow {
            row: concept_row("detections/encoded_powershell"),
            summary: summary.clone(),
        },
        DetectionRow {
            row: concept_rows().remove(1),
            summary: bare_summary,
        },
    ];
    for row in &rows {
        add("DetectionRow", v(row.clone()));
    }
    let list = DetectionsOutcome {
        database: "gecko_example".into(),
        actor: "alice".into(),
        as_of: Some(at("2026-12-01T00:00:00Z")),
        known_at: Some(at("2026-12-02T00:00:00Z")),
        basis,
        window_seconds: 604_800,
        declared_platforms: strings(&["Windows"]),
        rules: rows,
        notes: strings(&["no sensor file is synced"]),
    };
    add("DetectionsOutcome", v(list.clone()));
    add(
        "DetectionsOutcome",
        v(DetectionsOutcome {
            as_of: None,
            known_at: None,
            ..list
        }),
    );

    let technique = TechniqueRef {
        concept_id: "stix/attack-pattern/t1059-001".into(),
        attack_id: Some("T1059.001".into()),
        name: Some("PowerShell".into()),
        live: true,
        retired_attack_id: None,
        replaced_by: None,
    };
    add("TechniqueRef", v(technique.clone()));
    let dead = TechniqueRef {
        concept_id: "stix/attack-pattern/t1086".into(),
        attack_id: None,
        name: None,
        live: false,
        retired_attack_id: Some("T1086".into()),
        replaced_by: Some("T1059.001".into()),
    };
    add("TechniqueRef", v(dead.clone()));
    let ending = ScheduledEnding {
        edge_id: "mem/edge/2".into(),
        effective_at: at("2027-01-01T00:00:00Z"),
    };
    add("ScheduledEnding", v(ending.clone()));
    add("ClaimProcedure", v(current_procedure()));
    add("ClaimProcedure", v(retired_procedure()));
    let active = ActiveClaim {
        belief_id: "mem/bel/1".into(),
        technique: technique.clone(),
        procedure: Some(current_procedure()),
        entrenchment: Tier::UserStated,
        confidence: Some(0.9),
        visibility: Audience::Team,
        owners: strings(&["alice"]),
        method: Method::HumanAssertion,
        run_id: Some("run-1".into()),
        valid_from: at("2026-12-01T00:00:00Z"),
        ending: Some(ending.clone()),
    };
    add("ActiveClaim", v(active.clone()));
    let bare_active = ActiveClaim {
        procedure: None,
        ending: None,
        confidence: None,
        visibility: Audience::Private,
        run_id: None,
        technique: dead.clone(),
        ..active.clone()
    };
    add("ActiveClaim", v(bare_active));
    let ended = EndedClaim {
        belief_id: "mem/bel/2".into(),
        technique: technique.clone(),
        procedure: Some(retired_procedure()),
        entrenchment: Tier::Llm,
        confidence: Some(0.5),
        visibility: Audience::Team,
        owners: strings(&["agent"]),
        run_id: Some("run-2".into()),
        valid_from: at("2026-11-01T00:00:00Z"),
        valid_to: Some(at("2026-11-15T00:00:00Z")),
        reason: EndReason::Superseded,
        edge_id: Some("mem/edge/1".into()),
        ended_recorded_at: Some(at("2026-11-10T00:00:00Z")),
    };
    add("EndedClaim", v(ended.clone()));
    let expired = EndedClaim {
        procedure: None,
        confidence: None,
        run_id: None,
        valid_to: None,
        reason: EndReason::Expired,
        edge_id: None,
        ended_recorded_at: None,
        ..ended.clone()
    };
    add("EndedClaim", v(expired));
    let sensor = SensorRef {
        concept_id: "sensors/sensor/edr".into(),
        title: Some("EDR".into()),
    };
    add("SensorRef", v(sensor.clone()));
    add(
        "SensorRef",
        v(SensorRef {
            title: None,
            ..sensor.clone()
        }),
    );
    let mets = [
        RequirementMet::CollectedByLogSource {
            sensors: vec![sensor.clone()],
        },
        RequirementMet::CoveredByFallback {
            sensors: vec![sensor],
        },
        RequirementMet::Missing,
        RequirementMet::Unassessed,
    ];
    for met in &mets {
        add("RequirementMet", v(met.clone()));
    }
    let requirement = RequirementReport {
        name: "WinEventLog:Security".into(),
        key: "wineventlog:security".into(),
        channels: strings(&["4688"]),
        component: Some("Process Creation".into()),
        component_key: Some("process creation".into()),
        met_by: mets[0].clone(),
    };
    add("RequirementReport", v(requirement.clone()));
    add(
        "RequirementReport",
        v(RequirementReport {
            component: None,
            component_key: None,
            met_by: RequirementMet::Missing,
            ..requirement.clone()
        }),
    );
    let analytic = AnalyticReport {
        analytic: Some("AN0001".into()),
        concept_id: "stix/x-mitre-analytic/an0001".into(),
        status: PlatformCheckStatus::Covered,
        requirements: vec![requirement],
    };
    add("AnalyticReport", v(analytic.clone()));
    add(
        "AnalyticReport",
        v(AnalyticReport {
            analytic: None,
            status: PlatformCheckStatus::Blind,
            requirements: vec![],
            ..analytic.clone()
        }),
    );
    let platform = PlatformTelemetry {
        platform: "Windows".into(),
        status: PlatformCheckStatus::Covered,
        analytics: vec![analytic],
    };
    add("PlatformTelemetry", v(platform.clone()));
    let checklist = TechniqueTelemetry {
        technique: "stix/attack-pattern/t1059-001".into(),
        platforms: vec![platform],
    };
    add("TechniqueTelemetry", v(checklist.clone()));
    let disposition = Disposition {
        belief_id: "mem/bel/3".into(),
        verdict: DetectionVerdict::TruePositive,
        at: at("2026-12-01T14:21:00Z"),
        entrenchment: Tier::UserStated,
        visibility: Audience::Team,
        owners: strings(&["alice"]),
        run_id: Some("run-3".into()),
        rests_on: strings(&["mem/bel/1"]),
        ending: Some(ending),
    };
    add("Disposition", v(disposition.clone()));
    add(
        "Disposition",
        v(Disposition {
            ending: None,
            run_id: None,
            rests_on: vec![],
            ..disposition.clone()
        }),
    );
    let detail = DetectionDetail {
        basis,
        window_seconds: 604_800,
        declared_platforms: strings(&["Windows"]),
        status: RuleStatus::Covered,
        claims: vec![active],
        ended_claims: vec![ended],
        ended_claims_total: 1,
        ended_claims_truncated: false,
        telemetry: vec![checklist],
        precision,
        dispositions: vec![disposition],
        dispositions_total: 101,
        dispositions_truncated: true,
        notes: vec![],
    };
    let mut details = concept_details().into_iter();
    let full = details.next().expect("a full detail");
    let bare = details.last().expect("a bare detail");
    add(
        "DetectionOutcome",
        v(DetectionOutcome {
            database: "gecko_example".into(),
            actor: "alice".into(),
            as_of: Some(at("2026-12-01T00:00:00Z")),
            known_at: None,
            rule: concept_doc(full),
            detail: detail.clone(),
        }),
    );
    add(
        "DetectionOutcome",
        v(DetectionOutcome {
            database: "gecko_example".into(),
            actor: "bob".into(),
            as_of: None,
            known_at: Some(at("2026-12-02T00:00:00Z")),
            rule: concept_doc(bare.clone()),
            detail: DetectionDetail {
                status: RuleStatus::Unmapped,
                claims: vec![],
                ended_claims: vec![],
                ended_claims_total: 0,
                telemetry: vec![],
                precision: no_precision,
                dispositions: vec![],
                dispositions_total: 0,
                dispositions_truncated: false,
                notes: strings(&["no ATT&CK techniques are synced"]),
                ..detail
            },
        }),
    );
    add("ConceptDoc", v(concept_doc(bare)));
}

/// The threat components, with both sides of each optional field; `finding` is one that a
/// procedure shows.
fn threat_fixtures(add: &mut impl FnMut(&'static str, Value), finding: Finding) {
    let at = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let as_both = GivenAs {
        subject: Some("G0099".into()),
        object: Some("T1086".into()),
    };
    add("GivenAs", v(as_both.clone()));
    let as_neither = GivenAs {
        subject: None,
        object: None,
    };
    add("GivenAs", v(as_neither));
    let quoted = Said {
        source: "intel/acme".into(),
        quote: Some("they ran PowerShell".into()),
        confidence: Some(70),
        from: Some(at),
        until: Some(at),
        given_as: Some(as_both),
    };
    add("Said", v(quoted.clone()));
    let attack = Said {
        source: "attack".into(),
        quote: None,
        confidence: None,
        from: None,
        until: None,
        given_as: None,
    };
    add("Said", v(attack.clone()));
    let link = Link {
        said: vec![attack, quoted.clone()],
        more: 1,
    };
    add("Link", v(link.clone()));
    let via = Via {
        id: "stix/campaign/c0024".into(),
        link: link.clone(),
    };
    add("Via", v(via.clone()));
    let through_campaign = ThroughCampaign {
        id: "stix/campaign/c0024".into(),
        attack_id: Some("C0024".into()),
        title: Some("A Compromise".into()),
        link: link.clone(),
        attributed: link.clone(),
    };
    add("ThroughCampaign", v(through_campaign.clone()));
    let unnamed = ThroughCampaign {
        attack_id: None,
        title: None,
        ..through_campaign.clone()
    };
    add("ThroughCampaign", v(unnamed));
    let row_use = RowUse {
        direct: Some(link.clone()),
        campaigns: vec![through_campaign],
    };
    add("RowUse", v(row_use.clone()));
    add("RowUse", v(RowUse::default()));
    let used_by = UsedBy {
        direct: Some(link.clone()),
        campaigns: vec![via.clone()],
    };
    add("UsedBy", v(used_by.clone()));
    add("UsedBy", v(UsedBy::default()));
    let in_a_report = Named {
        source: "intel/acme".into(),
        id: "report--1".into(),
        title: Some("A report".into()),
        scope: Some("campaign".into()),
    };
    add("Named", v(in_a_report.clone()));
    let in_an_untitled = Named {
        title: None,
        scope: None,
        ..in_a_report.clone()
    };
    add("Named", v(in_an_untitled));

    let collection = LoadedCollection {
        bundle: "attack".into(),
        name: "Enterprise ATT&CK".into(),
        version: Some("20.1".into()),
    };
    add("LoadedCollection", v(collection.clone()));
    let unversioned = LoadedCollection {
        version: None,
        ..collection.clone()
    };
    add("LoadedCollection", v(unversioned));
    let attack = ReplySource {
        id: "attack".into(),
        marking: None,
        imported_at: None,
        collections: vec![collection],
    };
    add("ReplySource", v(attack.clone()));
    let acme = ReplySource {
        id: "intel/acme".into(),
        marking: Some(Marking::Amber),
        imported_at: Some(at),
        collections: vec![],
    };
    add("ReplySource", v(acme.clone()));

    let group = ThreatObject {
        id: "stix/intrusion-set/g0016".into(),
        concept_id: Some("stix/intrusion-set/g0016".into()),
        kind: StixKind::IntrusionSet,
        attack_id: Some("G0016".into()),
        retired_attack_id: Some("G0099".into()),
        stix_id: Some("intrusion-set--1".into()),
        title: Some("APT29".into()),
        also_known_as: strings(&["Cozy Bear"]),
        description: Some("A group.".into()),
        live: false,
        revoked: true,
        deprecated: true,
        retired_at: Some(at),
        platforms: strings(&["Windows"]),
        replaced_by: Some("stix/intrusion-set/g0017".into()),
        sources: strings(&["attack", "intel/acme"]),
    };
    add("ThreatObject", v(group.clone()));
    let theirs = ThreatObject {
        id: "acme:galaxy:threat-actor:Axiom".into(),
        concept_id: None,
        kind: StixKind::ThreatActor,
        attack_id: None,
        retired_attack_id: None,
        stix_id: None,
        title: None,
        also_known_as: vec![],
        description: None,
        live: true,
        revoked: false,
        deprecated: false,
        retired_at: None,
        platforms: vec![],
        replaced_by: None,
        sources: strings(&["intel/acme"]),
    };
    add("ThreatObject", v(theirs.clone()));
    let using = ThreatRow {
        object: group.clone(),
        matched_name: Some("Operation X".into()),
        matched_in: Some("intel/acme".into()),
        used: Some(row_use),
        named_together: vec![in_a_report.clone()],
    };
    add("ThreatRow", v(using.clone()));
    let named = ThreatRow {
        object: theirs,
        matched_name: None,
        matched_in: None,
        used: None,
        named_together: vec![],
    };
    add("ThreatRow", v(named.clone()));
    let related_use = RelatedUse {
        concept_id: "stix/attack-pattern/t1053".into(),
        attack_id: Some("T1053".into()),
        name: Some("Scheduled Task/Job".into()),
        relation: Relation::Parent,
        used: using.used.clone(),
        named_together: using.named_together.clone(),
    };
    add("RelatedUse", v(&related_use));
    let related_named = RelatedUse {
        attack_id: None,
        name: None,
        used: None,
        ..related_use.clone()
    };
    add("RelatedUse", v(&related_named));
    let related = RelatedThreatRow {
        object: using.object.clone(),
        matched_name: using.matched_name.clone(),
        matched_in: using.matched_in.clone(),
        via: vec![related_use, related_named],
    };
    add("RelatedThreatRow", v(&related));
    let bare_related = RelatedThreatRow {
        matched_name: None,
        matched_in: None,
        ..related.clone()
    };
    add("RelatedThreatRow", v(&bare_related));
    let threats = ThreatsOutcome {
        database: "d".into(),
        threats: Threats {
            total: 7,
            withheld_sources: 1,
            sources: vec![attack.clone(), acme.clone()],
            named_together_only: Some(2),
            threats: vec![using, named],
            threats_by_related_technique: vec![related, bare_related],
            related_total: Some(5),
            related_named_together_only: Some(1),
        },
    };
    add("ThreatsOutcome", v(threats.clone()));
    let by_name = ThreatsOutcome {
        threats: Threats {
            named_together_only: None,
            threats_by_related_technique: vec![],
            related_total: None,
            related_named_together_only: None,
            ..threats.threats
        },
        ..threats
    };
    add("ThreatsOutcome", v(by_name));

    for kind in [
        MatchedKind::Source,
        MatchedKind::Title,
        MatchedKind::OtherName,
        MatchedKind::AttackId,
        MatchedKind::CveId,
        MatchedKind::Value,
    ] {
        add("MatchedKind", v(kind));
    }
    let matched = Matched {
        kind: MatchedKind::Value,
        text: "evil.example".into(),
    };
    add("Matched", v(matched.clone()));
    let held = SourceCounts {
        reports: 1,
        threats: 2,
        software: 3,
        techniques: 4,
        other_techniques: 5,
        vulnerabilities: 6,
        indicators: 7,
        others: 8,
        statements: 9,
        steps: 10,
        step_statements: 11,
    };
    add("SourceCounts", v(held));
    let found = SourceReportRow {
        source: "intel/acme".into(),
        marking: Some(Marking::Amber),
        imported_at: Some(at),
        titles: strings(&["A report"]),
        flow_scope: Some("campaign".into()),
        counts: held,
        matched: Some(matched),
    };
    add("SourceReportRow", v(found.clone()));
    let unmarked = SourceReportRow {
        marking: None,
        imported_at: None,
        titles: vec![],
        flow_scope: None,
        matched: None,
        ..found.clone()
    };
    add("SourceReportRow", v(unmarked.clone()));
    let listed = ReportsOutcome {
        database: "d".into(),
        reports: SourceReports {
            total: 2,
            withheld_sources: 1,
            reports: vec![found, unmarked],
        },
    };
    add("ReportsOutcome", v(listed));

    let basis = ThreatBasis {
        claims: ClaimsBasis::AsOf,
        findings: ClaimsBasis::AsOf,
        documents: ReferenceBasis::Current,
        attack: ReferenceBasis::Current,
        sensors: ReferenceBasis::Current,
        sources: ReferenceBasis::Current,
    };
    add("ThreatBasis", v(basis));
    let says = Says {
        kind: "threat-actor".into(),
        title: Some("Cozy Bear".into()),
        also_known_as: strings(&["Operation X"]),
        quote: Some("An actor.".into()),
    };
    add("Says", v(says.clone()));
    let says_little = Says {
        title: None,
        quote: None,
        ..says.clone()
    };
    add("Says", v(says_little));
    let attack = ThreatSource {
        source: attack,
        says: None,
    };
    add("ThreatSource", v(attack.clone()));
    let acme = ThreatSource {
        source: acme,
        says: Some(says),
    };
    add("ThreatSource", v(acme.clone()));
    let report = ThreatReport {
        source: "intel/acme".into(),
        id: "attack-flow--1".into(),
        kind: "attack-flow".into(),
        scope: Some("campaign".into()),
        title: Some("A report".into()),
        author: Some("Acme".into()),
        published: Some(at),
    };
    add("ThreatReport", v(report.clone()));
    let bare_report = ThreatReport {
        kind: "report".into(),
        scope: None,
        title: None,
        author: None,
        published: None,
        ..report.clone()
    };
    add("ThreatReport", v(bare_report.clone()));
    let campaign = ThreatRef {
        id: "stix/campaign/c0024".into(),
        concept_id: Some("stix/campaign/c0024".into()),
        attack_id: Some("C0024".into()),
        title: Some("A Compromise".into()),
    };
    let unnamed = ThreatRef {
        id: "threat-actor--1".into(),
        concept_id: None,
        attack_id: None,
        title: None,
    };
    let attributed = |threat: &ThreatRef| AttributedRef {
        threat: threat.clone(),
        link: link.clone(),
    };
    add("AttributedRef", v(attributed(&campaign)));
    add("AttributedRef", v(attributed(&unnamed)));
    let software = ThreatSoftware {
        software: campaign.clone(),
        used_by,
    };
    add("ThreatSoftware", v(software.clone()));
    let used = ThreatUse {
        direct: Some(link.clone()),
        campaigns: vec![via.clone()],
        software: vec![via],
    };
    add("ThreatUse", v(used.clone()));
    add("ThreatUse", v(ThreatUse::default()));
    let other = OtherTechnique {
        id: "attack-pattern--1".into(),
        attack_id: Some("T9999".into()),
        name: Some("Something New".into()),
        retired: false,
        used: used.clone(),
        named_together: vec![in_a_report.clone()],
    };
    add("OtherTechnique", v(other.clone()));
    let bare_other = OtherTechnique {
        attack_id: None,
        name: None,
        retired: true,
        ..other.clone()
    };
    add("OtherTechnique", v(bare_other.clone()));
    let check = PlatformCheck {
        platform: "Windows".into(),
        status: PlatformCheckStatus::Blind,
    };
    add("PlatformCheck", v(check.clone()));
    let through = ThreatClaim {
        claim: ClaimCell {
            belief_id: "mem/bel/1".into(),
            logic_id: "detections/x".into(),
            entrenchment: Tier::UserStated,
            confidence: Some(0.8),
        },
        procedure: Some("procedures/schtasks-remote".into()),
        definition_changed: Some(true),
    };
    add("ThreatClaim", v(through.clone()));
    let unspecified = ThreatClaim {
        procedure: None,
        definition_changed: None,
        ..through.clone()
    };
    add("ThreatClaim", v(unspecified.clone()));
    let related_procedure = RelatedProcedure {
        concept_id: "procedures/schtasks-remote".into(),
        title: Some("Remote scheduled task".into()),
        status: Some("draft".into()),
        retired: false,
    };
    add("RelatedProcedure", v(&related_procedure));
    let gone = RelatedProcedure {
        title: None,
        status: None,
        retired: true,
        ..related_procedure.clone()
    };
    add("RelatedProcedure", v(&gone));
    let related = RelatedTechnique {
        concept_id: "stix/attack-pattern/t1053".into(),
        attack_id: Some("T1053".into()),
        name: Some("Scheduled Task/Job".into()),
        relation: Relation::Parent,
        status: CellStatus::Covered,
        rules: vec![RuleRef {
            concept_id: "detections/x".into(),
            title: Some("A rule".into()),
        }],
        rules_more: 2,
        procedures: vec![related_procedure, gone],
        procedures_more: 1,
    };
    add("RelatedTechnique", v(&related));
    let bare_related = RelatedTechnique {
        attack_id: None,
        name: None,
        relation: Relation::SubTechnique,
        rules: vec![],
        procedures: vec![],
        ..related.clone()
    };
    add("RelatedTechnique", v(&bare_related));
    let technique = ThreatTechnique {
        held: HeldTechnique {
            concept_id: "stix/attack-pattern/t1053-005".into(),
            attack_id: Some("T1053.005".into()),
            name: Some("Scheduled Task".into()),
            parent: Some("stix/attack-pattern/t1053".into()),
            status: CellStatus::Blind,
            telemetry: vec![check],
            claims: vec![through, unspecified],
            procedures: strings(&["procedures/schtasks-remote"]),
        },
        used: used.clone(),
        named_together: vec![in_a_report],
        related_techniques: vec![related, bare_related],
    };
    add("ThreatTechnique", v(technique.clone()));
    let bare = ThreatTechnique {
        held: HeldTechnique {
            attack_id: None,
            name: None,
            parent: None,
            status: CellStatus::Undetected,
            telemetry: vec![],
            claims: vec![],
            procedures: vec![],
            ..technique.held.clone()
        },
        related_techniques: vec![],
        ..technique.clone()
    };
    add("ThreatTechnique", v(bare.clone()));
    let rule = RuleRef {
        concept_id: "detections/x".into(),
        title: Some("A rule".into()),
    };
    add("RuleRef", v(rule.clone()));
    let untitled = RuleRef {
        title: None,
        ..rule.clone()
    };
    add("RuleRef", v(untitled.clone()));
    let procedure = ThreatProcedure {
        concept_id: "procedures/schtasks-remote".into(),
        title: Some("Remote scheduled task".into()),
        status: Some("draft".into()),
        retired: false,
        platforms: strings(&["Windows"]),
        log_sources: strings(&["WinEventLog:Security"]),
        latest_findings: vec![finding],
    };
    add("ThreatProcedure", v(procedure.clone()));
    let gone = ThreatProcedure {
        title: None,
        status: None,
        retired: true,
        latest_findings: vec![],
        ..procedure.clone()
    };
    add("ThreatProcedure", v(gone.clone()));
    let some = StatusCounts {
        live: 1,
        covered: 0,
        blind: 1,
        unassessed: 0,
        undetected: 0,
    };
    let links = LinkCounts {
        direct: some,
        campaigns: some,
        software: some,
    };
    add("LinkCounts", v(links));
    let other_techniques = OtherCounts {
        direct: 1,
        campaigns: 0,
        software: 2,
        named_together: 3,
    };
    add("OtherCounts", v(other_techniques));
    let all_sources = AllCounts {
        links,
        named_together: some,
        other_techniques,
    };
    add("AllCounts", v(all_sources));
    let counts = ThreatCounts {
        attack: links,
        all_sources,
    };
    add("ThreatCounts", v(counts));
    report_fixtures(
        add,
        &technique,
        &rule,
        &procedure,
        basis,
        &attack.source,
        &quoted,
    );
    let threat = Threat {
        basis,
        withheld_sources: 1,
        threat: group,
        sources: vec![attack, acme],
        reports: vec![report, bare_report],
        campaigns: vec![attributed(&campaign)],
        attributed_to: vec![attributed(&unnamed)],
        software: vec![software],
        techniques: vec![technique, bare],
        other_techniques: vec![other, bare_other],
        rules: vec![rule, untitled],
        procedures: vec![procedure, gone],
        counts,
        notes: strings(&["this does not say how the threat performed a technique"]),
    };
    let outcome = ThreatOutcome {
        database: "d".into(),
        actor: "alice".into(),
        as_of: Some(at),
        known_at: Some(at),
        threat,
    };
    add("ThreatOutcome", v(outcome.clone()));
    add(
        "ThreatOutcome",
        v(ThreatOutcome {
            as_of: None,
            known_at: None,
            ..outcome
        }),
    );
}

/// The components of one source's report, with both sides of each optional field.
fn report_fixtures(
    add: &mut impl FnMut(&'static str, Value),
    technique: &ThreatTechnique,
    rule: &RuleRef,
    procedure: &ThreatProcedure,
    basis: ThreatBasis,
    attack: &ReplySource,
    said: &Said,
) {
    let at = said.from;
    let named = NamedBy {
        named_by: strings(&["report--1"]),
        named_by_more: 2,
    };
    let also_in = strings(&["attack", "intel/beta"]);
    let used_by = vec![Via {
        id: "stix/intrusion-set/g0016".into(),
        link: Link {
            said: vec![said.clone()],
            more: 0,
        },
    }];
    let report = HeldReport {
        id: "attack-flow--1".into(),
        kind: "attack-flow".into(),
        scope: Some("campaign".into()),
        title: Some("A report".into()),
        author: Some("Acme".into()),
        published: at,
        quote: Some("They came in.".into()),
    };
    let bare_report = HeldReport {
        kind: "report".into(),
        scope: None,
        title: None,
        author: None,
        published: None,
        quote: None,
        ..report.clone()
    };
    let threat = ReportThreat {
        threat: ThreatRef {
            id: "stix/intrusion-set/g0016".into(),
            concept_id: Some("stix/intrusion-set/g0016".into()),
            attack_id: Some("G0016".into()),
            title: Some("APT29".into()),
        },
        kind: "intrusion-set".into(),
        live: true,
        replaced_ids: strings(&["G0099"]),
        named: named.clone(),
        also_in: also_in.clone(),
        also_in_more: 2,
    };
    let bare_threat = ReportThreat {
        threat: ThreatRef {
            id: "threat-actor--1".into(),
            concept_id: None,
            attack_id: None,
            title: None,
        },
        live: false,
        replaced_ids: vec![],
        also_in: vec![],
        also_in_more: 2,
        ..threat.clone()
    };
    let related = technique.related_techniques.iter();
    let related: Vec<ReportRelatedTechnique> = related
        .map(|related| ReportRelatedTechnique {
            related: related.clone(),
            also_in: strings(&["intel/other"]),
            also_in_more: 2,
        })
        .collect();
    let technique = ReportTechnique {
        held: technique.held.clone(),
        replaced_ids: strings(&["T1086"]),
        used_by: used_by.clone(),
        in_flow: true,
        named: named.clone(),
        also_in: also_in.clone(),
        also_in_more: 2,
        related_techniques: related.clone(),
    };
    let bare_technique = ReportTechnique {
        in_flow: false,
        related_techniques: vec![],
        ..technique.clone()
    };
    let other_technique = ReportOtherTechnique {
        id: "attack-pattern--1".into(),
        attack_id: Some("T9999".into()),
        name: Some("Something New".into()),
        retired: false,
        used_by,
        in_flow: true,
        named: named.clone(),
        also_in: also_in.clone(),
        also_in_more: 2,
    };
    let bare_other_technique = ReportOtherTechnique {
        attack_id: None,
        name: None,
        retired: true,
        in_flow: false,
        ..other_technique.clone()
    };
    let hole = ReportVulnerability {
        id: "vulnerability--1".into(),
        cve_id: Some("CVE-2025-49704".into()),
        title: Some("ToolShell".into()),
        quote: Some("It is exploited.".into()),
        named: named.clone(),
        also_in,
        also_in_more: 2,
    };
    let bare_hole = ReportVulnerability {
        cve_id: None,
        title: None,
        quote: None,
        ..hole.clone()
    };
    let indicator = ReportIndicator {
        id: "indicator--1".into(),
        kind: "indicator".into(),
        value: Some("evil.example".into()),
        pattern: Some("[domain-name:value = 'evil.example']".into()),
        valid_until: at,
        title: Some("C2".into()),
        named: named.clone(),
    };
    let bare_indicator = ReportIndicator {
        value: None,
        pattern: None,
        valid_until: None,
        title: None,
        ..indicator.clone()
    };
    let other = ReportOther {
        id: "identity--1".into(),
        kind: "identity".into(),
        title: Some("A victim".into()),
        named: named.clone(),
    };
    let bare_other = ReportOther {
        title: None,
        ..other.clone()
    };
    let statement = ReportStatement {
        subject: "threat-actor--1".into(),
        verb: "targets".into(),
        object: "identity--1".into(),
        said: said.clone(),
    };
    let counts = ReportCounts {
        techniques: StatusCounts::default(),
        held: SourceCounts::default(),
    };
    for row in [&report, &bare_report] {
        add("HeldReport", v(row));
    }
    for row in [&threat, &bare_threat] {
        add("ReportThreat", v(row));
    }
    add("ReportTechnique", v(&technique));
    add("ReportTechnique", v(&bare_technique));
    add("ReportRelatedTechnique", v(&related[0]));
    for row in [&other_technique, &bare_other_technique] {
        add("ReportOtherTechnique", v(row));
    }
    for row in [&hole, &bare_hole] {
        add("ReportVulnerability", v(row));
    }
    for row in [&indicator, &bare_indicator] {
        add("ReportIndicator", v(row));
    }
    for row in [&other, &bare_other] {
        add("ReportOther", v(row));
    }
    add("ReportStatement", v(&statement));
    add("ReportCounts", v(counts));
    flow_fixtures(add, &basis, attack, rule, procedure, &technique);
    let outcome = ReportOutcome {
        database: "d".into(),
        actor: "alice".into(),
        as_of: at,
        known_at: at,
        report: SourceReport {
            basis,
            withheld_sources: 1,
            source: "intel/acme".into(),
            sources: vec![attack.clone()],
            reports: vec![report, bare_report],
            threats: vec![threat.clone(), bare_threat],
            software: vec![threat],
            techniques: vec![technique],
            other_techniques: vec![other_technique, bare_other_technique],
            vulnerabilities: vec![hole, bare_hole],
            indicators: vec![indicator, bare_indicator],
            others: vec![other, bare_other],
            statements: vec![statement],
            rules: vec![rule.clone()],
            procedures: vec![procedure.clone()],
            counts,
            notes: strings(&["1 indicator is not listed"]),
        },
    };
    add("ReportOutcome", v(&outcome));
    let now = ReportOutcome {
        as_of: None,
        known_at: None,
        ..outcome
    };
    add("ReportOutcome", v(&now));
}

/// The Attack Flow's components: every variant of each enum and both sides of each optional
/// field.
fn flow_fixtures(
    add: &mut impl FnMut(&'static str, Value),
    basis: &ThreatBasis,
    attack: &ReplySource,
    rule: &RuleRef,
    procedure: &ThreatProcedure,
    technique: &ReportTechnique,
) {
    let at = Some(chrono::DateTime::UNIX_EPOCH);
    for when in [When::Start, When::Then, When::True, When::False] {
        add("When", v(when));
    }
    for kind in [StepKind::Action, StepKind::Condition, StepKind::Operator] {
        add("StepKind", v(kind));
    }
    let next = FlowNext {
        n: 2,
        when: When::Then,
    };
    add("FlowNext", v(next));
    let asset = StepRelated {
        id: "attack-asset--1".into(),
        kind: "attack-asset".into(),
        title: Some("A server".into()),
        how: "asset".into(),
    };
    add("StepRelated", v(&asset));
    let untitled = StepRelated {
        title: None,
        ..asset.clone()
    };
    add("StepRelated", v(&untitled));
    let step = FlowStep {
        n: 1,
        id: "attack-action--1".into(),
        kind: StepKind::Action,
        name: Some("Get in".into()),
        quote: Some("By mail.".into()),
        confidence: Some(70),
        from: at,
        until: at,
        tactic: Some("TA0001".into()),
        technique: Some("stix/attack-pattern/t1059-001".into()),
        visible_on: strings(&["Windows"]),
        related: vec![asset, untitled],
        related_more: 1,
        next: vec![next],
    };
    add("FlowStep", v(&step));
    let bare_step = FlowStep {
        kind: StepKind::Condition,
        name: None,
        quote: None,
        confidence: None,
        from: None,
        until: None,
        tactic: None,
        technique: None,
        visible_on: vec![],
        related: vec![],
        next: vec![],
        ..step.clone()
    };
    add("FlowStep", v(&bare_step));
    let whole = FlowHead {
        id: "attack-flow--1".into(),
        title: Some("A flow".into()),
        scope: Some("campaign".into()),
        author: Some("Acme".into()),
        quote: Some("How they got in.".into()),
        starts: vec![1],
        first_visible: Some(vec![1]),
        unseen_ends: Some(vec![2]),
    };
    add("FlowHead", v(&whole));
    let bare_head = FlowHead {
        title: None,
        scope: None,
        author: None,
        quote: None,
        starts: vec![],
        first_visible: None,
        unseen_ends: None,
        ..whole.clone()
    };
    add("FlowHead", v(&bare_head));
    let done = FlowTechnique {
        held: technique.held.clone(),
        replaced_ids: strings(&["T1086"]),
        related_techniques: technique
            .related_techniques
            .iter()
            .map(|t| t.related.clone())
            .collect(),
    };
    add("FlowTechnique", v(&done));
    let alone = FlowTechnique {
        related_techniques: vec![],
        ..done.clone()
    };
    add("FlowTechnique", v(&alone));
    let other = FlowOtherTechnique {
        id: "attack-pattern--1".into(),
        attack_id: Some("T9999".into()),
        name: Some("Something New".into()),
        retired: true,
    };
    add("FlowOtherTechnique", v(&other));
    let bare_other = FlowOtherTechnique {
        attack_id: None,
        name: None,
        retired: false,
        ..other.clone()
    };
    add("FlowOtherTechnique", v(&bare_other));
    let outcome = FlowOutcome {
        database: "d".into(),
        actor: "alice".into(),
        as_of: at,
        known_at: at,
        flow: FlowReport {
            basis: *basis,
            withheld_sources: 1,
            source: "intel/acme".into(),
            sources: vec![attack.clone()],
            flow: whole,
            steps: vec![step, bare_step],
            techniques: vec![done, alone],
            other_techniques: vec![other, bare_other],
            rules: vec![rule.clone()],
            procedures: vec![procedure.clone()],
            notes: strings(&["the flow is a plan"]),
        },
    };
    add("FlowOutcome", v(&outcome));
    let now = FlowOutcome {
        as_of: None,
        known_at: None,
        ..outcome
    };
    add("FlowOutcome", v(&now));
}

/// The STIX catalog and neighborhood components: every variant of each enum and both
/// sides of each optional field.
fn stix_fixtures(add: &mut impl FnMut(&'static str, Value)) {
    for kind in StixKind::ALL {
        add("StixKind", v(kind));
    }
    let retired_at = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let full = StixRow {
        concept_id: "stix/attack-pattern/t1059-001".into(),
        kind: StixKind::AttackPattern,
        attack_id: Some("T1059.001".into()),
        retired_attack_id: Some("T1059.999".into()),
        stix_id: Some("attack-pattern--60000000-0000-4000-8000-000000000001".into()),
        title: Some("PowerShell".into()),
        also_known_as: strings(&["pwsh"]),
        matched_name: Some("pwsh".into()),
        description: Some("Adversaries may abuse PowerShell.".into()),
        live: false,
        revoked: true,
        deprecated: true,
        retired_at: Some(retired_at),
        platforms: strings(&["Windows"]),
        tactics: strings(&["TA0002"]),
        parent: Some("stix/attack-pattern/t1059".into()),
        replaced_by: Some("stix/attack-pattern/t1059-002".into()),
    };
    add("StixRow", v(full.clone()));
    let bare = StixRow {
        concept_id: "stix/tool/s0001".into(),
        kind: StixKind::Tool,
        attack_id: None,
        retired_attack_id: None,
        stix_id: None,
        title: None,
        also_known_as: vec![],
        matched_name: None,
        description: None,
        live: true,
        revoked: false,
        deprecated: false,
        retired_at: None,
        platforms: vec![],
        tactics: vec![],
        parent: None,
        replaced_by: None,
    };
    add("StixRow", v(bare.clone()));
    add(
        "StixCatalogOutcome",
        v(StixCatalogOutcome {
            database: "d".into(),
            total: 3,
            has_more: true,
            next_cursor: Some("sealed".into()),
            rows: vec![full],
        }),
    );
    add(
        "StixCatalogOutcome",
        v(StixCatalogOutcome {
            database: "d".into(),
            total: 1,
            has_more: false,
            next_cursor: None,
            rows: vec![bare],
        }),
    );
    let node = GraphNode {
        concept_id: "stix/attack-pattern/t1059".into(),
        entity_type: "attack-pattern".into(),
        title: Some("Command and Scripting Interpreter".into()),
        attack_id: Some("T1059".into()),
        retired_attack_id: Some("T1059.999".into()),
        live: true,
        hop: 0,
    };
    add("GraphNode", v(node.clone()));
    let plain = GraphNode {
        concept_id: "detections/encoded_powershell".into(),
        entity_type: "concept".into(),
        title: None,
        attack_id: None,
        retired_attack_id: None,
        live: true,
        hop: 1,
    };
    add("GraphNode", v(plain.clone()));
    let claim = EdgeClaim {
        belief_id: "mem/bel/1".into(),
        entrenchment: Tier::UserStated,
        confidence: Some(0.9),
    };
    add("EdgeClaim", v(claim.clone()));
    let unrated = EdgeClaim {
        belief_id: "mem/bel/2".into(),
        entrenchment: Tier::Llm,
        confidence: None,
    };
    add("EdgeClaim", v(unrated.clone()));
    let pair = |source: &str, target: &str| (source.to_string(), target.to_string());
    let simple = |make: fn(String, String) -> GraphEdge| {
        let (source, target) = pair("stix/a", "stix/b");
        make(source, target)
    };
    let edges = vec![
        GraphEdge::TechniqueDetection {
            source: "detections/encoded_powershell".into(),
            target: "stix/attack-pattern/t1059".into(),
            claim_count: 2,
            human_verified: true,
            strongest: claim,
        },
        GraphEdge::TechniqueDetection {
            source: "detections/other".into(),
            target: "stix/attack-pattern/t1059".into(),
            claim_count: 1,
            human_verified: false,
            strongest: unrated,
        },
        simple(|source, target| GraphEdge::SubtechniqueOf { source, target }),
        simple(|source, target| GraphEdge::RevokedBy { source, target }),
        simple(|source, target| GraphEdge::AttributedTo { source, target }),
        simple(|source, target| GraphEdge::Uses { source, target }),
        simple(|source, target| GraphEdge::Mitigates { source, target }),
        simple(|source, target| GraphEdge::Indicates { source, target }),
        simple(|source, target| GraphEdge::TechniqueTactic { source, target }),
    ];
    for edge in &edges {
        add("GraphEdge", v(edge));
    }
    let truncated = Truncation {
        nodes: true,
        edges: true,
        omitted_nodes: 4,
        omitted_edges: 9,
    };
    add("Truncation", v(truncated));
    add("Truncation", v(Truncation::default()));
    let basis = NeighborhoodBasis {
        claims: ClaimsBasis::AsOf,
        attack: ReferenceBasis::Current,
        documents: ReferenceBasis::Current,
    };
    add("NeighborhoodBasis", v(basis));
    add(
        "NeighborhoodOutcome",
        v(NeighborhoodOutcome {
            database: "d".into(),
            actor: "alice".into(),
            as_of: Some(retired_at),
            known_at: Some(retired_at),
            basis,
            seed: "stix/attack-pattern/t1059".into(),
            hops: 2,
            nodes: vec![node, plain],
            edges,
            truncated,
        }),
    );
    add(
        "NeighborhoodOutcome",
        v(NeighborhoodOutcome {
            database: "d".into(),
            actor: "alice".into(),
            as_of: None,
            known_at: None,
            basis: NeighborhoodBasis {
                claims: ClaimsBasis::Current,
                ..basis
            },
            seed: "stix/tool/s0001".into(),
            hops: 1,
            nodes: vec![],
            edges: vec![],
            truncated: Truncation::default(),
        }),
    );
}

/// The telemetry map components: both sides of each optional field.
fn telemetry_map_fixtures(add: &mut impl FnMut(&'static str, Value)) {
    let start = MapStart {
        concept_id: "stix/intrusion-set/g0016".into(),
        entity_type: "intrusion-set".into(),
        title: Some("APT32".into()),
        attack_id: Some("G0016".into()),
    };
    add("MapStart", v(start.clone()));
    let retired_document = MapStart {
        concept_id: "detections/old".into(),
        entity_type: "concept".into(),
        title: None,
        attack_id: None,
    };
    add("MapStart", v(retired_document.clone()));
    let reached = ReachCounts { direct: 1, any: 2 };
    add("ReachCounts", v(reached));
    let platform = MapPlatform {
        platform: "Windows".into(),
        declared: true,
        direct: 1,
        any: 2,
    };
    add("MapPlatform", v(platform.clone()));
    let claimed = MapTechnique {
        concept_id: "stix/attack-pattern/t1059-001".into(),
        attack_id: Some("T1059.001".into()),
        name: Some("PowerShell".into()),
        parent: Some("stix/attack-pattern/t1059".into()),
        status: CellStatus::Blind,
        overlay: Some(OverlayMatch {
            direct: true,
            via_software: false,
        }),
        claims: vec![ClaimCell {
            belief_id: "mem/bel/1".into(),
            logic_id: "detections/encoded_powershell".into(),
            entrenchment: Tier::UserStated,
            confidence: Some(0.9),
        }],
        telemetry: PlatformTelemetry {
            platform: "Windows".into(),
            status: PlatformCheckStatus::Blind,
            analytics: vec![AnalyticReport {
                analytic: Some("AN0001".into()),
                concept_id: "stix/x-mitre-analytic/an0001".into(),
                status: PlatformCheckStatus::Blind,
                requirements: vec![],
            }],
        },
    };
    add("MapTechnique", v(claimed.clone()));
    let unclaimed = MapTechnique {
        concept_id: "stix/attack-pattern/t9998".into(),
        attack_id: None,
        name: None,
        parent: None,
        status: CellStatus::Undetected,
        overlay: None,
        claims: vec![],
        telemetry: PlatformTelemetry {
            platform: "Windows".into(),
            status: PlatformCheckStatus::Unassessed,
            analytics: vec![],
        },
    };
    add("MapTechnique", v(unclaimed.clone()));
    let rule = MapRule {
        concept_id: "detections/encoded_powershell".into(),
        title: Some("Encoded PowerShell".into()),
        retired_at: None,
        precision: RulePrecision::default(),
    };
    add("MapRule", v(rule.clone()));
    let retired_rule = MapRule {
        concept_id: "detections/old".into(),
        title: None,
        retired_at: Some(at("2026-12-01T00:00:00Z")),
        precision: RulePrecision::default(),
    };
    add("MapRule", v(retired_rule.clone()));
    let map = TelemetryMap {
        basis: DetectionBasis {
            claims: ClaimsBasis::AsOf,
            verdicts: ClaimsBasis::AsOf,
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
            sensors: ReferenceBasis::Current,
        },
        attack_techniques: true,
        detection_strategies: true,
        start: Some(start),
        reached,
        platforms: vec![platform],
        platform: Some("Windows".into()),
        techniques: vec![claimed, unclaimed],
        rules: vec![rule],
        retired_claims: vec![],
        notes: strings(&["no sensor file declares platform 'Linux'"]),
    };
    let outcome = TelemetryMapOutcome {
        database: "gecko_example".into(),
        actor: "alice".into(),
        as_of: Some(at("2026-12-01T00:00:00Z")),
        known_at: Some(at("2026-12-01T00:00:00Z")),
        map,
    };
    add("TelemetryMapOutcome", v(outcome.clone()));
    add(
        "TelemetryMapOutcome",
        v(TelemetryMapOutcome {
            as_of: None,
            known_at: None,
            map: TelemetryMap {
                start: None,
                platforms: vec![],
                platform: None,
                techniques: vec![],
                rules: vec![retired_rule],
                retired_claims: vec![RetiredClaim {
                    belief_id: "mem/bel/2".into(),
                    logic_id: "detections/old".into(),
                    technique_concept_id: "stix/attack-pattern/t9999".into(),
                    retired_attack_id: None,
                }],
                ..outcome.map
            },
            ..outcome
        }),
    );
}

/// The matrix and Navigator layer components: every variant of each enum and both
/// sides of each optional field.
fn matrix_fixtures(add: &mut impl FnMut(&'static str, Value)) {
    for status in [
        CellStatus::Covered,
        CellStatus::Blind,
        CellStatus::Unassessed,
        CellStatus::Undetected,
    ] {
        add("CellStatus", v(status));
    }
    for relation in [Relation::Parent, Relation::SubTechnique] {
        add("Relation", v(relation));
    }
    for basis in [
        ClaimsBasis::Current,
        ClaimsBasis::AsOf,
        ClaimsBasis::AsRecorded,
    ] {
        add("ClaimsBasis", v(basis));
    }
    add("ReferenceBasis", v(ReferenceBasis::Current));
    let basis = MatrixBasis {
        claims: ClaimsBasis::AsOf,
        attack: ReferenceBasis::Current,
        sensors: ReferenceBasis::Current,
    };
    add("MatrixBasis", v(basis));
    let claim = ClaimCell {
        belief_id: "mem/bel/1".into(),
        logic_id: "detections/encoded_powershell".into(),
        entrenchment: Tier::UserStated,
        confidence: Some(0.9),
    };
    add("ClaimCell", v(claim.clone()));
    add(
        "ClaimCell",
        v(ClaimCell {
            confidence: None,
            ..claim.clone()
        }),
    );
    let platform = PlatformCell {
        platform: "Windows".into(),
        status: CellStatus::Covered,
    };
    add("PlatformCell", v(platform.clone()));
    let used = OverlayMatch {
        direct: true,
        via_software: false,
    };
    add("OverlayMatch", v(used));
    let counts = StatusCounts {
        live: 4,
        covered: 1,
        blind: 1,
        unassessed: 0,
        undetected: 2,
    };
    add("StatusCounts", v(counts));
    let row = MatrixRow {
        technique: "stix/attack-pattern/t1059".into(),
        sub_techniques: strings(&["stix/attack-pattern/t1059-001"]),
    };
    add("MatrixRow", v(row.clone()));
    let tactic = MatrixTactic {
        concept_id: "stix/x-mitre-tactic/ta0002".into(),
        attack_id: Some("TA0002".into()),
        shortname: Some("execution".into()),
        name: Some("Execution".into()),
        rows: vec![row],
        counts,
    };
    add("MatrixTactic", v(tactic.clone()));
    add(
        "MatrixTactic",
        v(MatrixTactic {
            attack_id: None,
            shortname: None,
            name: None,
            rows: vec![],
            ..tactic.clone()
        }),
    );
    let cell = MatrixCell {
        concept_id: "stix/attack-pattern/t1059-001".into(),
        attack_id: Some("T1059.001".into()),
        name: Some("PowerShell".into()),
        parent: Some("stix/attack-pattern/t1059".into()),
        sub_techniques: vec![],
        tactics: strings(&["TA0002"]),
        status: CellStatus::Covered,
        platforms: vec![platform],
        rule_count: 1,
        human_verified: true,
        strongest: Some(claim.clone()),
        claims: vec![claim],
        overlay: Some(used),
    };
    add("MatrixCell", v(cell.clone()));
    let undetected = MatrixCell {
        concept_id: "stix/attack-pattern/t1059".into(),
        attack_id: None,
        name: None,
        parent: None,
        sub_techniques: strings(&["stix/attack-pattern/t1059-001"]),
        status: CellStatus::Undetected,
        platforms: vec![],
        rule_count: 0,
        human_verified: false,
        strongest: None,
        claims: vec![],
        overlay: None,
        ..cell.clone()
    };
    add("MatrixCell", v(undetected.clone()));
    let totals = MatrixTotals {
        counts,
        claims_on_retired_techniques: 1,
    };
    add("MatrixTotals", v(totals));
    let retired = RetiredClaim {
        belief_id: "mem/bel/2".into(),
        logic_id: "detections/old".into(),
        technique_concept_id: "stix/attack-pattern/t9999".into(),
        retired_attack_id: Some("T9999".into()),
    };
    add("RetiredClaim", v(retired.clone()));
    add(
        "RetiredClaim",
        v(RetiredClaim {
            retired_attack_id: None,
            ..retired.clone()
        }),
    );
    let overlay_counts = OverlayCounts {
        techniques: 2,
        covered: 1,
        blind: 0,
        unassessed: 0,
        undetected: 1,
    };
    add("OverlayCounts", v(overlay_counts));
    let overlay = OverlaySummary {
        concept_id: "stix/intrusion-set/g0016".into(),
        stix_id: Some("intrusion-set--g0016".into()),
        attack_id: Some("G0016".into()),
        name: Some("APT32".into()),
        r#type: "intrusion-set".into(),
        direct: overlay_counts,
        any: overlay_counts,
    };
    add("OverlaySummary", v(overlay.clone()));
    add(
        "OverlaySummary",
        v(OverlaySummary {
            stix_id: None,
            attack_id: None,
            name: None,
            ..overlay.clone()
        }),
    );
    let at = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let matrix = Matrix {
        basis,
        platform: Some("Windows".into()),
        declared_platforms: strings(&["Windows"]),
        attack_platforms: strings(&["Linux", "Windows"]),
        domains: strings(&["enterprise-attack"]),
        attack_version: Some("20.1".into()),
        tactics: vec![tactic],
        techniques: vec![cell, undetected],
        totals,
        overlay: Some(overlay),
        retired_claims: vec![retired],
        notes: strings(&["no sensor file declares platform 'Linux'"]),
    };
    add(
        "MatrixOutcome",
        v(MatrixOutcome {
            database: "gecko_example".into(),
            actor: "alice".into(),
            as_of: Some(at),
            known_at: Some(at),
            matrix: matrix.clone(),
        }),
    );
    add(
        "MatrixOutcome",
        v(MatrixOutcome {
            database: "gecko_example".into(),
            actor: "alice".into(),
            as_of: None,
            known_at: None,
            matrix: Matrix {
                platform: None,
                attack_version: None,
                overlay: None,
                ..matrix.clone()
            },
        }),
    );

    let metadata = NavigatorMetadata {
        name: "database".into(),
        value: "gecko_example".into(),
    };
    add("NavigatorMetadata", v(metadata.clone()));
    let versions = NavigatorVersions {
        attack: Some("20".into()),
        navigator: "5.3.2".into(),
        layer: "4.5".into(),
    };
    add("NavigatorVersions", v(versions.clone()));
    add(
        "NavigatorVersions",
        v(NavigatorVersions {
            attack: None,
            ..versions.clone()
        }),
    );
    let filters = NavigatorFilters {
        platforms: strings(&["Windows"]),
    };
    add("NavigatorFilters", v(filters.clone()));
    let legend = NavigatorLegendItem {
        label: "Covered".into(),
        color: "#2ECC81".into(),
    };
    add("NavigatorLegendItem", v(legend.clone()));
    let technique = NavigatorTechnique {
        technique_id: "T1059.001".into(),
        color: Some("#2ECC81".into()),
        comment: Some("covered · user-stated 0.90 · 1 rule".into()),
        enabled: true,
        show_subtechniques: false,
        metadata: vec![NavigatorMetadata {
            name: "overlay".into(),
            value: "direct".into(),
        }],
    };
    add("NavigatorTechnique", v(technique.clone()));
    let parent = NavigatorTechnique {
        technique_id: "T1059".into(),
        color: None,
        comment: None,
        enabled: true,
        show_subtechniques: true,
        metadata: vec![],
    };
    add("NavigatorTechnique", v(parent.clone()));
    let layer = NavigatorLayer {
        name: "GECKO coverage — gecko_example".into(),
        versions,
        domain: "enterprise-attack".into(),
        description: "Detection claims holding now visible to alice.".into(),
        filters: Some(filters),
        techniques: vec![parent, technique],
        legend_items: vec![legend],
        metadata: vec![metadata],
    };
    add("NavigatorLayer", v(layer.clone()));
    add(
        "NavigatorLayer",
        v(NavigatorLayer {
            filters: None,
            ..layer
        }),
    );
}

fn stale_component() -> StaleComponent {
    StaleComponent {
        sensor: "edr".into(),
        component: "old-component".into(),
    }
}

fn sub_techniques() -> SubTechniqueCount {
    SubTechniqueCount {
        claimed: 1,
        total: 3,
    }
}

fn undetected() -> UndetectedTechnique {
    UndetectedTechnique {
        concept_id: "attack/T1059".into(),
        attack_id: Some("T1059".into()),
        sub_techniques: Some(sub_techniques()),
        tactics: strings(&["TA0002"]),
    }
}

fn tactic() -> TacticCoverage {
    TacticCoverage {
        attack_id: "TA0002".into(),
        concept_id: "attack/TA0002".into(),
        shortname: Some("execution".into()),
        name: Some("Execution".into()),
        live: 10,
        undetected: 4,
        techniques: strings(&["T1059"]),
    }
}

fn claim_ref() -> ClaimRef {
    ClaimRef {
        concept_id: "detections/x".into(),
        technique: Some("T1059".into()),
        technique_concept_id: "attack/T1059".into(),
    }
}

fn log_source_to_add() -> LogSourceToAdd {
    LogSourceToAdd {
        log_source: "sysmon".into(),
        key: "sysmon:1".into(),
        channels: strings(&["Microsoft-Windows-Sysmon/Operational"]),
    }
}

fn source_step() -> SourceStep {
    SourceStep {
        platform: "windows".into(),
        add: vec![log_source_to_add()],
        unblinds: vec![claim_ref()],
        cumulative_unblinded: 1,
    }
}

fn unfixable(reason: UnfixableReason) -> UnfixableClaim {
    UnfixableClaim {
        claim: claim_ref(),
        platform: "macos".into(),
        reason,
    }
}

fn executions() -> Vec<ExecutionOutcome> {
    let failure = |kind| ExecutionFailure {
        kind,
        message: "it failed".into(),
    };
    vec![
        ExecutionOutcome::succeeded(json!({"greeting": "hello"}), 12)
            .with_logs(strings(&["hello"]), false),
        ExecutionOutcome::failed(failure(FailureKind::Script), json!(null), 3)
            .with_logs(strings(&["Uncaught Error"]), true),
        ExecutionOutcome::failed(failure(FailureKind::Timeout), json!(null), 600_000),
        ExecutionOutcome::failed(failure(FailureKind::OutputLimit), json!(null), 5),
        ExecutionOutcome::failed(failure(FailureKind::Trap), json!(null), 5),
        ExecutionOutcome::failed(failure(FailureKind::InvalidOutput), json!(null), 5),
        ExecutionOutcome::failed(failure(FailureKind::Setup), json!(null), 0),
    ]
}

/// Real values of every response type, serialized by serde, each under the name of
/// the component schema it must satisfy. Every `Option` is filled somewhere, and
/// enums appear in each variant.
fn fixtures() -> Vec<(&'static str, Value)> {
    let db = || "gecko_example".to_string();
    let actor = || "alice".to_string();
    let run = || "run-1".to_string();
    let mut out: Vec<(&'static str, Value)> = Vec::new();
    let mut add = |name: &'static str, value: Value| out.push((name, value));

    // Errors: one runtime code, one server code and a conflict with holders.
    add(
        "ApiErrorBody",
        envelope(RuntimeError::database_not_found("nope", "no such database").into()),
    );
    add(
        "ApiErrorBody",
        envelope(ApiError::server(ServerErrorCode::Unauthorized, "no token")),
    );
    add(
        "ApiErrorBody",
        envelope(ApiError::server(
            ServerErrorCode::NotCancellable,
            "a running sync_okf job cannot be cancelled",
        )),
    );
    add(
        "ApiErrorBody",
        envelope(
            Conflict {
                holders: vec![
                    Holder::request(HoldKind::MemoryWrite),
                    Holder::job(HoldKind::SyncStix, "job-1".into()),
                ],
            }
            .into(),
        ),
    );

    // System.
    for (allowed_roots, editable_roots) in [
        (vec![], vec![]),
        (strings(&["/srv/okf", "/srv/stix"]), strings(&["/srv/okf"])),
    ] {
        add(
            "Health",
            v(Health {
                version: "0.1.0".into(),
                extensions: strings(&["cyber"]),
                cyber_compiled: true,
                semantic_index_enabled: true,
                embedder: "stub".into(),
                actor: actor(),
                allow_query: false,
                allowed_roots,
                editable_roots,
            }),
        );
    }
    let unusable = |setting: Option<&str>| PendingConfig::Unusable {
        setting: setting.map(Into::into),
    };
    for pending in [
        PendingConfig::Current,
        PendingConfig::Changed {
            settings: strings(&["identity.actor", "typedb.endpoint"]),
        },
        unusable(Some("server.port")),
        unusable(None),
        PendingConfig::Unknown,
    ] {
        add("PendingConfig", v(pending));
    }
    let configured = |name: &str, description: Option<&str>| ConfiguredCheck {
        name: name.into(),
        description: description.map(Into::into),
        timeout_secs: 300,
    };
    for description in [None, Some("No warnings")] {
        add("ConfiguredCheck", v(configured("lint", description)));
    }
    add(
        "CheckList",
        v(CheckList {
            checks: vec![configured("lint", None)],
        }),
    );
    for status in [Status::Ok, Status::Warn, Status::Fail] {
        add("Status", v(status));
    }
    add("CheckResult", v(check("config", Status::Ok)));
    add(
        "DoctorReport",
        v(DoctorReport {
            ok: false,
            checks: vec![
                check("config", Status::Ok),
                check("typedb", Status::Warn),
                check("model", Status::Fail),
            ],
        }),
    );
    add(
        "DatabasesOutcome",
        v(DatabasesOutcome {
            databases: strings(&["a", "b"]),
        }),
    );
    add(
        "SchemaInitOutcome",
        v(SchemaInitOutcome {
            database: db(),
            extensions: strings(&["mem", "cyber"]),
        }),
    );
    add("DropOutcome", v(DropOutcome { database: db() }));
    let bundle = BundleStatus {
        name: "hello".into(),
        path: Some("/bundles/hello".into()),
    };
    add("BundleStatus", v(bundle.clone()));
    add(
        "StatusOutcome",
        v(StatusOutcome {
            database: db(),
            bundles: vec![
                bundle,
                BundleStatus {
                    name: "bare".into(),
                    path: None,
                },
            ],
        }),
    );
    add(
        "Watermark",
        v(Watermark {
            database: db(),
            token: "ab".repeat(32),
        }),
    );

    // Playbooks.
    for p in playbooks() {
        add("PlaybookSummary", v(p));
    }
    add(
        "PlaybookListOutcome",
        v(PlaybookListOutcome {
            database: db(),
            playbooks: playbooks(),
            has_more: true,
            next_cursor: Some("playbooks/c".into()),
        }),
    );
    for p in playbooks() {
        add(
            "PlaybookDetail",
            v(PlaybookDetail {
                database: db(),
                permissions: playbook_permissions(),
                playbook: p,
                program: Some("1".into()),
                body: Some("# Hello".into()),
            }),
        );
    }

    for p in playbook_permissions() {
        if let Some(connection) = &p.connection {
            add("ConnectionInfo", v(connection));
        }
        if let Some(folder) = &p.folder {
            add("FolderInfo", v(folder));
        }
        add("PlaybookPermission", v(p));
    }
    for method in [HttpMethod::Get, HttpMethod::Post] {
        add("HttpMethod", v(method));
    }
    for reason in [
        PermissionReason::NotApproved,
        PermissionReason::Changed,
        PermissionReason::NoConnection,
        PermissionReason::NoFolder,
        PermissionReason::NotReady,
    ] {
        add("PermissionReason", v(reason));
    }
    add(
        "PlaybookPermissions",
        v(PlaybookPermissions {
            database: db(),
            concept_id: "playbooks/a".into(),
            permissions: playbook_permissions(),
        }),
    );

    // Editing: a bundle that can be edited and one that cannot, and each state of a forecast.
    let bundles = vec![
        EditableBundle {
            name: "attack".into(),
            path: None,
            folders: None,
            folders_truncated: false,
            reason: Some("it is no directory".into()),
        },
        EditableBundle {
            name: "rig".into(),
            path: Some("/abs/rig".into()),
            folders: Some(strings(&["", "playbooks"])),
            folders_truncated: true,
            reason: None,
        },
    ];
    for b in &bundles {
        add("EditableBundle", v(b));
    }
    add(
        "EditableBundlesOutcome",
        v(EditableBundlesOutcome {
            database: db(),
            bundles,
        }),
    );
    add(
        "ConceptFile",
        v(ConceptFile {
            bundle: "rig".into(),
            bundle_path: "/abs/rig".into(),
            concept_id: "playbooks/a".into(),
            path: "/abs/rig/playbooks/a.md".into(),
            text: "---\ntype: playbook\n---\n".into(),
            revision: "0".repeat(64),
        }),
    );
    add(
        "SavedFile",
        v(SavedFile {
            bundle_path: "/abs/rig".into(),
            path: "/abs/rig/playbooks/a.md".into(),
            revision: "0".repeat(64),
        }),
    );
    let changed = |id: &str, playbook| SyncedConcept {
        id: id.into(),
        playbook,
    };
    add("SyncedConcept", v(changed("playbooks/b", true)));
    let refused = |this_file| SyncForecast::Refused {
        message: "b.md: no type".into(),
        this_file,
    };
    let forecasts = [
        SyncForecast::Known {
            added: vec![changed("playbooks/b", true)],
            updated: vec![changed("notes/c", false)],
            removed: vec![changed("notes/d", false)],
            more: 3,
        },
        refused(Some(false)),
        refused(None),
        SyncForecast::Unknown {
            message: "the database lacks a type".into(),
        },
    ];
    let permissions = [
        ("http:web", false, Some(PermissionReason::Changed)),
        ("mem:assert", true, None),
    ]
    .map(|(scope, allowed, reason)| PermissionForecast {
        scope: scope.into(),
        allowed,
        reason,
    });
    for p in &permissions {
        add("PermissionForecast", v(p));
    }
    for (forecast, file_synced) in forecasts
        .into_iter()
        .zip([Some(true), None, None, Some(false)])
    {
        add("SyncForecast", v(&forecast));
        add(
            "FilePreview",
            v(FilePreview {
                permissions: permissions.to_vec(),
                file_synced,
                warnings: strings(&["a.md: odd"]),
                forecast,
            }),
        );
    }

    // Knowledge.
    for b in bundle_infos() {
        add("BundleInfo", v(b));
    }
    add(
        "BundleListOutcome",
        v(BundleListOutcome {
            database: db(),
            bundles: bundle_infos(),
        }),
    );
    add(
        "SchemaOutcome",
        v(SchemaOutcome {
            database: db(),
            schema: "define\n  entity concept @doc(\"An OKF concept.\");".into(),
        }),
    );
    for r in concept_rows() {
        add("ConceptRow", v(r));
    }
    for (has_more, next_cursor) in [(true, Some("playbooks/a".to_string())), (false, None)] {
        add(
            "ConceptListOutcome",
            v(ConceptListOutcome {
                database: db(),
                concepts: concept_rows(),
                has_more,
                next_cursor,
            }),
        );
    }
    for c in citations() {
        add("CitationTarget", v(c.target.clone()));
        add("Citation", v(c));
    }
    for l in concept_links() {
        add("ConceptLink", v(l));
    }
    add(
        "Verification",
        v(Verification {
            verified_by: "bob".into(),
            verified_at: at("2026-12-01T12:00:00Z"),
        }),
    );
    for b in linked_beliefs() {
        add("LinkedBelief", v(b));
    }
    for d in concept_details() {
        add("ConceptDetail", v(d));
    }

    // Query.
    for c in concept_values() {
        add("ConceptValue", v(c));
    }
    for t in [
        TypeCategory::Entity,
        TypeCategory::Relation,
        TypeCategory::Attribute,
        TypeCategory::Role,
    ] {
        add("TypeCategory", v(t));
    }
    let row: BTreeMap<String, ConceptValue> = concept_values()
        .into_iter()
        .enumerate()
        .map(|(i, c)| (format!("x{i}"), c))
        .collect();
    for payload in [
        QueryPayload::Documents {
            documents: vec![json!({"title": "Hello"})],
        },
        QueryPayload::Rows { rows: vec![row] },
        QueryPayload::Ok,
    ] {
        add(
            "QueryOutcome",
            v(QueryOutcome {
                database: db(),
                truncated: false,
                payload,
            }),
        );
    }

    // Memory reads.
    for r in belief_rows() {
        add("BeliefRow", v(r));
    }
    for r in belief_list_rows() {
        for m in r.messages.iter().flatten() {
            add("CitedMessage", v(m));
        }
        add("BeliefListRow", v(r));
    }
    add(
        "BeliefListOutcome",
        v(BeliefListOutcome {
            database: db(),
            actor: actor(),
            page: BeliefPage {
                beliefs: belief_list_rows(),
                has_more: true,
                next_cursor: Some("cursor".into()),
            },
        }),
    );
    add("IntervalView", v(interval()));
    for e in endings() {
        add("EndingView", v(e));
    }
    for r in replaced_views() {
        add("ReplacedView", v(r));
    }
    for a in assumptions() {
        add("AssumptionView", v(a));
    }
    add("ContradictionView", v(contradiction()));
    add("DomainEdgePlayer", v(player()));
    add("DomainEdge", v(domain_edge()));
    for card in cards() {
        add(
            "BeliefCard",
            v(BeliefCard {
                database: db(),
                actor: actor(),
                card,
            }),
        );
    }
    add("BlastTarget", v(blast_target()));
    add("BlastDependent", v(blast_dependent()));
    add(
        "BlastRadiusPreview",
        v(BlastRadiusPreview {
            database: db(),
            actor: actor(),
            preview: BlastPreviewView {
                target: blast_target(),
                dependents: vec![blast_dependent()],
                dependents_total: 120,
                truncated: true,
            },
        }),
    );
    for kind in [NodeKind::Belief, NodeKind::Episode, NodeKind::Observation] {
        add("NodeKind", v(kind));
    }
    for n in prov_nodes() {
        add("ProvNode", v(n));
    }
    add("DerivationEdge", v(derivation()));
    for o in origins() {
        add("Origin", v(o));
    }
    add("OriginLink", v(origin_link()));
    add("SurfacedView", v(surfaced()));
    add("RetrievalView", v(retrieval()));
    add(
        "ProvenanceOutcome",
        v(ProvenanceOutcome {
            database: db(),
            actor: actor(),
            provenance: ProvenanceView {
                root: "b-1".into(),
                nodes: prov_nodes(),
                derivations: vec![derivation()],
                origins: vec![origin_link()],
                retrievals: vec![retrieval()],
                truncated: true,
            },
        }),
    );
    for o in observations() {
        add("ObservationSummary", v(&o));
        for output_tail in [Some("ok\n".to_string()), None] {
            add(
                "ObservationDetail",
                v(ObservationDetail {
                    database: db(),
                    actor: actor(),
                    view: ObservationView {
                        observation: o.clone(),
                        cited_by: strings(&["b-1"]),
                        output_tail,
                    },
                }),
            );
        }
    }
    for next_cursor in [Some("cursor".to_string()), None] {
        add(
            "ObservationListOutcome",
            v(ObservationListOutcome {
                database: db(),
                actor: actor(),
                page: ObservationPage {
                    observations: observations(),
                    has_more: next_cursor.is_some(),
                    next_cursor,
                },
            }),
        );
    }
    // Run reads.
    for f in run_facts() {
        let row = RunRow {
            facts: f,
            counts: run_counts(),
        };
        add("RunRow", v(row));
    }
    add("RunCounts", v(run_counts()));
    for c in run_concepts() {
        add("RunConcept", v(c));
    }
    for status in [
        ConceptStatus::Live,
        ConceptStatus::Retired,
        ConceptStatus::Missing,
    ] {
        add("ConceptStatus", v(status));
    }
    add("RunBelief", v(run_belief()));
    add("RunEpisode", v(run_episode()));
    add("RunRetrieval", v(run_retrieval()));
    for e in run_endings() {
        add("RunEnding", v(e));
    }
    for r in run_rests_on() {
        add("RunRestsOn", v(r));
    }
    for w in run_withdrawals() {
        add("RunWithdrawal", v(w));
    }
    for c in run_contradictions() {
        add("RunContradiction", v(c));
    }
    let off: [&[&str]; 2] = [&["http:web", "mem:observe"], &[]];
    let view = run_view(off[0]);
    add("RunBeliefSection", v(&view.beliefs));
    add("RunEpisodeSection", v(&view.episodes));
    add("RunRetrievalSection", v(&view.retrievals));
    add("ObservationSummarySection", v(&view.observations));
    add("RunEndingSection", v(&view.ended));
    add("RunWithdrawalSection", v(&view.withdrawals));
    add("RunRestsOnSection", v(&view.rests_on));
    add("RunContradictionSection", v(&view.contradictions));
    for (more, off) in [(true, off[0]), (false, off[1])] {
        add("RunView", v(run_view(off)));
        add(
            "RunListOutcome",
            v(RunListOutcome {
                database: db(),
                actor: actor(),
                page: RunPage {
                    runs: run_facts()
                        .into_iter()
                        .map(|facts| RunRow {
                            facts,
                            counts: run_counts(),
                        })
                        .collect(),
                    has_more: more,
                    next_cursor: more.then(|| "01J00000000000000000000000".into()),
                },
            }),
        );
        add(
            "RunDetail",
            v(RunDetail {
                database: db(),
                actor: actor(),
                run: run_view(off),
            }),
        );
    }
    // Audit reads.
    for e in timeline_events() {
        add("TimelineEvent", v(e));
    }
    for a in added_beliefs() {
        add("AddedCause", v(a.cause));
        add("AddedBelief", v(a));
    }
    for r in removed_beliefs() {
        add("RemovedCause", v(r.cause));
        add("RemovedBelief", v(r));
    }
    for a in anomaly_rows() {
        add("AnomalyStatus", v(a.status));
        add("AnomalyRow", v(a));
    }
    for more in [true, false] {
        add(
            "TimelineOutcome",
            v(TimelineOutcome {
                database: db(),
                actor: actor(),
                page: TimelinePage {
                    events: if more { timeline_events() } else { Vec::new() },
                    has_more: more,
                    next_cursor: more.then(|| "00ff".into()),
                },
            }),
        );
        add(
            "DiffOutcome",
            v(DiffOutcome {
                database: db(),
                actor: actor(),
                diff: BeliefDiff {
                    added: if more { added_beliefs() } else { Vec::new() },
                    removed: if more { removed_beliefs() } else { Vec::new() },
                    added_total: if more { 3 } else { 0 },
                    removed_total: if more { 150 } else { 0 },
                    truncated: more,
                },
            }),
        );
        add(
            "AnomalyListOutcome",
            v(AnomalyListOutcome {
                database: db(),
                actor: actor(),
                page: AnomalyPage {
                    anomalies: if more { anomaly_rows() } else { Vec::new() },
                    has_more: more,
                    next_cursor: more.then(|| "00ff".into()),
                },
            }),
        );
    }
    add("RecallChunk", v(chunk()));
    for (ranking, run_id) in [
        (RecallRanking::Similarity, Some(run())),
        (RecallRanking::Salience, Some(run())),
        (RecallRanking::Time, None),
    ] {
        add("RecallRanking", v(ranking));
        add(
            "RecallOutcome",
            v(RecallOutcome {
                database: db(),
                actor: actor(),
                run_id,
                ranking,
                identifiers: vec!["REP44".into()],
                chunks: vec![chunk()],
            }),
        );
    }

    // Memory writes.
    add(
        "ObserveOutcome",
        v(ObserveOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            id: "e-1".into(),
        }),
    );
    let mut replaced = vec![None];
    for undermined in undermined_lists() {
        let old = Replaced {
            id: "b-0".into(),
            edge_id: "mem/edge/1".into(),
            undermined: undermined.clone(),
        };
        add("Replaced", v(&old));
        replaced.push(Some(old));
        for effective_at in [Some(at("2026-12-01T10:00:00Z")), None] {
            add(
                "EndOutcome",
                v(EndOutcome {
                    database: db(),
                    actor: actor(),
                    run_id: run(),
                    id: "b-1".into(),
                    edge_id: "mem/edge/1".into(),
                    successor: effective_at.map(|_| "b-2".into()),
                    effective_at,
                    undermined: undermined.clone(),
                }),
            );
        }
        for kind in WithdrawnKind::ALL {
            let ending = kind == WithdrawnKind::Ending;
            add(
                "WithdrawOutcome",
                v(WithdrawOutcome {
                    database: db(),
                    actor: actor(),
                    run_id: run(),
                    edge_id: "mem/edge/1".into(),
                    kind,
                    restored: ending.then(|| "b-1".into()),
                    ended_successor: ending.then(|| EndedSuccessor {
                        id: "b-2".into(),
                        edge_id: "mem/edge/2".into(),
                    }),
                    undermined: undermined.clone(),
                }),
            );
        }
    }
    for replaced in replaced {
        add(
            "AssertOutcome",
            v(AssertOutcome::Written {
                database: db(),
                actor: actor(),
                run_id: run(),
                id: "b-1".into(),
                replaced,
            }),
        );
    }
    for undermined in Undermined::ALL {
        add(
            "UndermineRef",
            v(UndermineRef {
                id: "b-2".into(),
                undermined,
            }),
        );
    }
    add(
        "EndedSuccessor",
        v(EndedSuccessor {
            id: "b-2".into(),
            edge_id: "mem/edge/2".into(),
        }),
    );
    let near = NearDuplicateRow {
        belief: belief_rows().remove(0),
        similarity: 0.97,
        retracted: None,
    };
    let replaced = RetractionView {
        edge_id: "mem/edge/3".into(),
        ender: "alice".into(),
        at: at("2026-12-01T12:00:00Z"),
        reason: Some("it was a guess".into()),
        successor: Some("b-3".into()),
    };
    let bare = RetractionView {
        reason: None,
        successor: None,
        ..replaced.clone()
    };
    for retraction in [&replaced, &bare] {
        add("RetractionView", v(retraction));
    }
    let rejected = NearDuplicateRow {
        retracted: Some(replaced),
        ..near.clone()
    };
    for row in [&near, &rejected] {
        add("NearDuplicateRow", v(row));
    }
    let related = RelatedBelief {
        id: "b-4".into(),
        text: "the road is wet".into(),
        similarity: 0.6,
    };
    add("RelatedBelief", v(&related));
    let similar = SimilarBelief {
        id: "b-5".into(),
        text: "it rained".into(),
        similarity: 0.97,
        retracted: None,
    };
    let retracted = SimilarBelief {
        retracted: rejected.retracted.clone(),
        ..similar.clone()
    };
    for belief in [&similar, &retracted] {
        add("SimilarBelief", v(belief));
    }
    let written = |related| CandidateResult::Written {
        id: "b-6".into(),
        sources: vec!["e-1".into()],
        related,
    };
    let results = vec![
        written(Some(vec![related])),
        written(None),
        CandidateResult::Similar {
            near_duplicates: vec![similar, retracted],
            near_duplicates_more: true,
        },
        CandidateResult::Failed {
            error: ErrorEnvelope {
                code: ErrorCode::StorageError,
                field: None,
                message: "the disk is full".into(),
                details: None,
            },
        },
        CandidateResult::NotTried,
    ];
    for result in &results {
        add("CandidateResult", v(result));
    }
    add(
        "IngestOutcome",
        v(IngestOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            uncited_messages: 1,
            results,
        }),
    );
    add(
        "AssertOutcome",
        v(AssertOutcome::NearDuplicate {
            database: db(),
            actor: actor(),
            run_id: run(),
            near_duplicates: vec![near, rejected],
            near_duplicates_more: true,
        }),
    );
    add(
        "ContestOutcome",
        v(ContestOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            anomaly: "a-1".into(),
            edge_id: "mem/edge/4".into(),
        }),
    );
    let edge = RestsOnEdge {
        edge_id: "mem/edge/7".into(),
        assumption: "b-1".into(),
    };
    add("RestsOnEdge", v(&edge));
    add(
        "RestsOnOutcome",
        v(RestsOnOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            resting: "b-2".into(),
            edges: vec![edge],
        }),
    );

    // Cyber.
    add("MissingLogSource", v(missing_log_source()));
    add("BlindAnalytic", v(blind_analytic()));
    add("BlindedDetection", v(blinded_detection()));
    add(
        "BlindedDetection",
        v(BlindedDetection {
            technique: None,
            retired: None,
            ..blinded_detection()
        }),
    );
    add("StaleComponent", v(stale_component()));
    matrix_fixtures(&mut add);
    telemetry_map_fixtures(&mut add);
    stix_fixtures(&mut add);
    detections_fixtures(&mut add);
    let sensor = SensorRow {
        concept_id: "sensors/sensor/edr".into(),
        title: "edr".into(),
        kind: Some("edr".into()),
        platforms: vec!["Windows".into()],
        log_sources: vec!["WinEventLog:Sysmon".into()],
        fallback_components: vec!["Process Creation".into()],
    };
    add("SensorRow", v(sensor.clone()));
    add(
        "SensorRow",
        v(SensorRow {
            kind: None,
            ..sensor.clone()
        }),
    );
    add(
        "SensorsOutcome",
        v(SensorsOutcome {
            database: db(),
            sensors: Sensors {
                declared_platforms: vec!["Windows".into()],
                sensors: vec![sensor],
                stale_components: vec![stale_component()],
            },
        }),
    );
    let procedure_technique = TechniqueRef {
        concept_id: "stix/attack-pattern/t1053-005".into(),
        attack_id: Some("T1053.005".into()),
        name: Some("Scheduled Task".into()),
        live: true,
        retired_attack_id: Some("T1053".into()),
        replaced_by: Some("T1053.005".into()),
    };
    let cell = ClaimCell {
        belief_id: "mem/bel/1".into(),
        logic_id: "detections/x".into(),
        entrenchment: Tier::UserStated,
        confidence: Some(0.8),
    };
    let on_procedure = ProcedureClaim {
        claim: cell.clone(),
        technique: TechniqueBrief {
            concept_id: "attack-pattern--1".into(),
            attack_id: Some("T1053.005".into()),
        },
        definition_changed: true,
    };
    add("ProcedureClaim", v(on_procedure.clone()));
    for outcome in FindingOutcome::ALL {
        add("FindingOutcome", v(outcome));
    }
    for check in SensorCheck::ALL {
        add("SensorCheck", v(check));
    }
    let clean = Finding {
        belief_id: "mem/bel/3".into(),
        text: "Not observed: Remote scheduled task".into(),
        procedure: ClaimProcedure {
            concept_id: "procedures/schtasks-remote".into(),
            title: Some("Remote scheduled task".into()),
            retired: false,
            definition_changed: false,
        },
        techniques: vec!["T1053.005".into()],
        platform: "Windows".into(),
        outcome: FindingOutcome::NotObserved,
        hunt: Some(FindingHunt {
            concept_id: "hunts/tasks".into(),
            title: Some("Scheduled tasks".into()),
            retired: false,
        }),
        from: at("2026-11-01T00:00:00Z"),
        to: at("2026-11-30T23:59:59.999Z"),
        age_days: 2,
        location: "servers".into(),
        log_sources: vec!["WinEventLog:Security".into()],
        not_examined: Some("workstations".into()),
        inconclusive_because: None,
        sensor_check: Some(SensorCheck::Collected),
        entrenchment: Tier::UserStated,
        confidence: Some(0.8),
        visibility: Audience::Team,
        owners: vec!["ann".into()],
        method: Method::HumanAssertion,
        ending: Some(ScheduledEnding {
            edge_id: "mem/edge/3".into(),
            effective_at: at("2027-01-01T00:00:00Z"),
        }),
    };
    add("FindingHunt", v(clean.hunt.clone()));
    add(
        "FindingHunt",
        v(FindingHunt {
            concept_id: "hunts/gone".into(),
            title: None,
            retired: true,
        }),
    );
    add("Finding", v(clean.clone()));
    let unclear = Finding {
        outcome: FindingOutcome::Inconclusive,
        hunt: None,
        not_examined: None,
        inconclusive_because: Some("the log was cut".into()),
        sensor_check: None,
        confidence: None,
        ending: None,
        ..clean.clone()
    };
    add("Finding", v(unclear.clone()));
    let basis = FindingsBasis {
        findings: ClaimsBasis::AsOf,
        documents: ReferenceBasis::Current,
        attack: ReferenceBasis::Current,
    };
    add("FindingsBasis", v(basis));
    let hunt = HuntShown {
        concept_id: "hunts/tasks".into(),
        title: Some("Scheduled tasks".into()),
        hypothesis: Some("Attackers persist with scheduled tasks".into()),
        retired: false,
    };
    add("HuntShown", v(hunt.clone()));
    add(
        "HuntShown",
        v(HuntShown {
            concept_id: "hunts/gone".into(),
            title: None,
            hypothesis: None,
            retired: true,
        }),
    );
    let without = WithoutFindings {
        concept_id: "procedures/gone-task".into(),
        title: Some("Task on a retired host".into()),
        status: None,
        platforms: vec!["Linux".into()],
    };
    add("WithoutFindings", v(without.clone()));
    add(
        "FindingsOutcome",
        v(FindingsOutcome {
            database: db(),
            actor: actor(),
            as_of: Some(at("2026-12-01T00:00:00Z")),
            known_at: None,
            findings: Findings {
                basis,
                hunt: Some(hunt),
                findings: vec![clean.clone(), unclear.clone()],
                without_findings: Some(vec![without]),
            },
        }),
    );
    add(
        "FindingsOutcome",
        v(FindingsOutcome {
            database: db(),
            actor: actor(),
            as_of: None,
            known_at: Some(at("2026-12-02T00:00:00Z")),
            findings: Findings {
                basis,
                hunt: None,
                findings: vec![clean.clone()],
                without_findings: None,
            },
        }),
    );
    add(
        "RecordFindingOutcome",
        v(RecordFindingOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            reply: RecordFindingReply {
                belief_id: "mem/bel/3".into(),
                text: "Not observed: Remote scheduled task".into(),
                sensor_check: Some(SensorCheck::Collected),
            },
        }),
    );
    for undermined in undermined_lists() {
        add(
            "ReviseFindingOutcome",
            v(ReviseFindingOutcome {
                database: db(),
                actor: actor(),
                run_id: run(),
                reply: ReviseFindingReply {
                    belief_id: "mem/bel/4".into(),
                    replaced: "mem/bel/3".into(),
                    edge_id: "mem/edge/4".into(),
                    text: "Inconclusive: Remote scheduled task".into(),
                    sensor_check: None,
                    undermined,
                },
            }),
        );
    }
    threat_fixtures(&mut add, clean.clone());
    let procedure = ProcedureRow {
        concept_id: "procedures/schtasks-remote".into(),
        title: Some("Remote scheduled task".into()),
        status: Some("draft".into()),
        retired: false,
        techniques: vec![procedure_technique],
        platforms: vec!["Windows".into()],
        log_sources: vec!["WinEventLog:Security".into()],
        claims: vec![on_procedure.clone()],
        latest_findings: vec![clean, unclear],
    };
    add("ProcedureRow", v(procedure.clone()));
    let retired = ProcedureRow {
        concept_id: "procedures/gone".into(),
        title: None,
        status: None,
        retired: true,
        techniques: vec![],
        platforms: vec![],
        log_sources: vec![],
        claims: vec![on_procedure],
        latest_findings: vec![],
    };
    add("ProcedureRow", v(retired.clone()));
    add("OtherWays", v(OtherWays::Unknown));
    let basis = ProceduresBasis {
        claims: ClaimsBasis::AsRecorded,
        documents: ReferenceBasis::Current,
        attack: ReferenceBasis::Current,
    };
    add("ProceduresBasis", v(basis));
    add(
        "ProceduresOutcome",
        v(ProceduresOutcome {
            database: db(),
            actor: actor(),
            as_of: Some(at("2026-12-01T00:00:00Z")),
            known_at: Some(at("2026-12-02T00:00:00Z")),
            procedures: Procedures {
                basis,
                procedures: vec![procedure, retired],
                unspecified_claims: Some(vec![cell]),
                other_ways: Some(OtherWays::Unknown),
            },
        }),
    );
    add(
        "ProceduresOutcome",
        v(ProceduresOutcome {
            database: db(),
            actor: actor(),
            as_of: None,
            known_at: None,
            procedures: Procedures {
                basis: ProceduresBasis {
                    claims: ClaimsBasis::Current,
                    ..basis
                },
                procedures: vec![],
                unspecified_claims: None,
                other_ways: None,
            },
        }),
    );
    add(
        "BlindedOutcome",
        v(BlindedOutcome {
            database: db(),
            actor: "system".into(),
            report: Blinded {
                blinded_detections: vec![blinded_detection()],
                stale_sensor_components: vec![stale_component()],
            },
        }),
    );
    add("SubTechniqueCount", v(sub_techniques()));
    add("UndetectedTechnique", v(undetected()));
    add(
        "UndetectedTechnique",
        v(UndetectedTechnique {
            attack_id: None,
            sub_techniques: None,
            ..undetected()
        }),
    );
    add("TacticCoverage", v(tactic()));
    add(
        "CoverageGapsOutcome",
        v(CoverageGapsOutcome {
            database: db(),
            actor: "system".into(),
            report: CoverageGaps {
                undetected_techniques: vec![undetected()],
                by_tactic: vec![tactic()],
            },
        }),
    );
    add("ClaimRef", v(claim_ref()));
    add("LogSourceToAdd", v(log_source_to_add()));
    add("SourceStep", v(source_step()));
    for reason in [UnfixableReason::NoRequirements, UnfixableReason::NoAnalytic] {
        add("UnfixableReason", v(reason));
        add("UnfixableClaim", v(unfixable(reason)));
    }
    add(
        "SourceRecommendationOutcome",
        v(SourceRecommendationOutcome {
            database: db(),
            actor: "system".into(),
            report: SourceRecommendation {
                steps: vec![source_step()],
                unfixable: vec![unfixable(UnfixableReason::NoAnalytic)],
            },
        }),
    );
    add(
        "PrecisionOutcome",
        v(PrecisionOutcome {
            database: db(),
            actor: "system".into(),
            report: Precision {
                logic_id: "detections/x".into(),
                window_seconds: 86_400,
                counts: RulePrecision {
                    totals: VerdictCounts {
                        true_positives: 3,
                        false_positives: 1,
                        benign_true: 0,
                        precision: Some(0.75),
                    },
                    human_verified: VerdictCounts {
                        true_positives: 3,
                        false_positives: 1,
                        benign_true: 0,
                        precision: Some(0.75),
                    },
                    not_human_verified: VerdictCounts::default(),
                    by_entrenchment: vec![TierCounts {
                        entrenchment: Tier::UserStated,
                        counts: VerdictCounts {
                            true_positives: 3,
                            false_positives: 1,
                            benign_true: 0,
                            precision: Some(0.75),
                        },
                    }],
                },
            },
        }),
    );
    add(
        "ClaimOutcome",
        v(ClaimOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            reply: ClaimReply {
                belief_id: "b-1".into(),
                logic_id: "detections/x".into(),
                technique_id: "T1053.005".into(),
                procedure: Some(current_procedure()),
            },
        }),
    );
    add(
        "ClaimOutcome",
        v(ClaimOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            reply: ClaimReply {
                belief_id: "b-1".into(),
                logic_id: "detections/x".into(),
                technique_id: "T1059".into(),
                procedure: None,
            },
        }),
    );
    let procedures = [None, Some(current_procedure())];
    for (procedure, undermined) in procedures.into_iter().zip(undermined_lists()) {
        add(
            "PromoteClaimOutcome",
            v(PromoteClaimOutcome {
                database: db(),
                actor: actor(),
                run_id: run(),
                reply: PromoteClaimReply {
                    belief_id: "b-2".into(),
                    replaced: "b-1".into(),
                    edge_id: "mem/edge/1".into(),
                    logic_id: "detections/x".into(),
                    technique_id: "T1059".into(),
                    procedure,
                    undermined,
                },
            }),
        );
    }
    add(
        "ReviseDispositionOutcome",
        v(ReviseDispositionOutcome {
            database: db(),
            actor: actor(),
            run_id: run(),
            reply: ReviseDispositionReply {
                belief_id: "b-2".into(),
                replaced: "b-1".into(),
                edge_id: "mem/edge/1".into(),
                logic_id: "detections/x".into(),
                verdict: DetectionVerdict::TruePositive,
            },
        }),
    );
    for verdict in [
        DetectionVerdict::TruePositive,
        DetectionVerdict::FalsePositive,
        DetectionVerdict::BenignTrue,
    ] {
        add("DetectionVerdict", v(verdict));
        add(
            "DispositionOutcome",
            v(DispositionOutcome {
                database: db(),
                actor: actor(),
                run_id: run(),
                reply: DispositionReply {
                    belief_id: "b-1".into(),
                    logic_id: "detections/x".into(),
                    verdict,
                },
            }),
        );
    }

    // Playbook runs.
    for execution in executions() {
        if let Some(failure) = execution.failure() {
            add("ExecutionFailure", v(failure.clone()));
            add("FailureKind", v(failure.kind));
        }
        add("ExecutionOutcome", v(execution.clone()));
        add(
            "RunOutcome",
            v(RunOutcome {
                database: db(),
                run_id: run(),
                actor: actor(),
                concept_id: "playbooks/hello".into(),
                extensions: strings(&["cyber"]),
                execution,
                lifecycle: None,
                revoked_scopes: vec![],
            }),
        );
    }
    let lifecycles = [
        PlaybookLifecycle {
            okf_status: Some("deprecated".into()),
            superseded_by: strings(&["playbooks/new"]),
            stale_after: Some(at("2026-12-01T00:00:00Z")),
            is_stale: true,
        },
        PlaybookLifecycle {
            okf_status: None,
            superseded_by: Vec::new(),
            stale_after: None,
            is_stale: true,
        },
    ];
    for lifecycle in lifecycles {
        add("PlaybookLifecycle", v(&lifecycle));
        add(
            "RunOutcome",
            v(RunOutcome {
                database: db(),
                run_id: run(),
                actor: actor(),
                concept_id: "playbooks/old".into(),
                extensions: Vec::new(),
                execution: executions().remove(0),
                lifecycle: Some(lifecycle),
                revoked_scopes: vec!["mem:assert".into()],
            }),
        );
    }

    out.extend(job_fixtures());
    out
}

fn sync_result() -> SyncResult {
    SyncResult {
        concepts_inserted: 3,
        concepts_updated: 1,
        concepts_skipped: 2,
        concepts_deleted: 0,
        concepts_released: 1,
        concepts_retired: 1,
        links_attempted: 4,
        citations_attempted: 2,
        supersessions_attempted: 1,
    }
}

/// One of every job result, a record in every state, and an event of every frame.
fn job_fixtures() -> Vec<(&'static str, Value)> {
    let mut out: Vec<(&'static str, Value)> = Vec::new();
    let mut add = |name: &'static str, value: Value| out.push((name, value));
    let db = || "gecko_example".to_string();
    let bundle = || "example-bundle".to_string();

    for mode in [
        TypedbMode::Orchestrated,
        TypedbMode::Compose,
        TypedbMode::External,
    ] {
        add("TypedbMode", v(mode));
    }
    let up = |outcome, pid, guidance: Option<&str>| UpReport {
        mode: TypedbMode::Orchestrated,
        address: "127.0.0.1:1729".into(),
        pinned_version: "3.16.0-rc1".into(),
        outcome,
        pid,
        guidance: guidance.map(str::to_string),
    };
    let ups = [
        up(UpStatus::Started, Some(4242), None),
        up(UpStatus::AlreadyRunning, None, None),
        up(
            UpStatus::ExternalManaged,
            None,
            Some("start TypeDB yourself"),
        ),
    ];
    let down = |outcome, pid, graceful, guidance: Option<&str>| DownReport {
        mode: TypedbMode::Orchestrated,
        address: "127.0.0.1:1729".into(),
        outcome,
        pid,
        graceful,
        guidance: guidance.map(str::to_string),
    };
    let downs = [
        down(DownStatus::Stopped, Some(4242), Some(true), None),
        down(DownStatus::NotRunning, None, None, None),
        down(
            DownStatus::ExternalManaged,
            None,
            None,
            Some("stop TypeDB yourself"),
        ),
    ];
    let fetch = |outcome, files: &[&str]| ModelFetchOutcome {
        model_id: "BAAI/bge-large-en-v1.5@abc".into(),
        dest: "/models/bge".into(),
        source: "https://huggingface.co".into(),
        outcome,
        files: strings(files),
    };
    let fetches = [
        fetch(
            ModelFetchStatus::Downloaded,
            &["model.safetensors", "tokenizer.json"],
        ),
        fetch(ModelFetchStatus::CacheHit, &[]),
    ];
    for report in &ups {
        add("UpStatus", v(report.outcome));
        add("UpReport", v(report));
    }
    for report in &downs {
        add("DownStatus", v(report.outcome));
        add("DownReport", v(report));
    }
    for outcome in &fetches {
        add("ModelFetchStatus", v(outcome.outcome));
        add("ModelFetchOutcome", v(outcome));
    }
    add("SyncResult", v(sync_result()));
    let okf = SyncOkfOutcome {
        database: db(),
        bundle_name: bundle(),
        concepts_found: 6,
        warnings: strings(&["skipped notes/x.md"]),
        result: sync_result(),
    };
    let stix = SyncStixOutcome {
        database: db(),
        bundle_name: bundle(),
        concepts_found: 6,
        typed_relations: 4,
        analytic_requirements: 2,
        result: sync_result(),
    };
    let sensors = SyncSensorsOutcome {
        database: db(),
        bundle_name: bundle(),
        sensors_found: 2,
        result: sync_result(),
        notices: strings(&["unused data component"]),
    };
    add("SyncOkfOutcome", v(&okf));
    add("SyncStixOutcome", v(&stix));
    add("SyncSensorsOutcome", v(&sensors));
    let ids = |id: &str| Listed {
        count: 1,
        first: strings(&[id]),
    };
    let retired = |replaced_by: Option<&str>| RetiredId {
        attack_id: "T1086".into(),
        replaced_by: replaced_by.map(String::from),
    };
    let only_here = OnlyHere {
        actors: 1,
        campaigns: 0,
        software: 2,
        techniques: 3,
    };
    let intel = SyncIntelOutcome {
        database: db(),
        source: "winter".into(),
        objects_found: 9,
        records: 7,
        statements: 2,
        mentions: 3,
        left_out: [("misp-object".to_string(), 1)].into(),
        recognised: Recognised {
            unknown_attack_ids: ids("T9999"),
            retired_attack_ids: 2,
            retired_first: vec![retired(None), retired(Some("T1059.001"))],
            other_kind: ids("T1105"),
            stubs_in_attack: 1,
            unmatched_stubs: ids("malware--1"),
            only_here: only_here.clone(),
        },
        marking: Some(Marking::Amber),
        unread_markings: ids("tlp:odd"),
        result: sync_result(),
    };
    add("SyncIntelOutcome", v(&intel));
    let source = IntelSourceRow {
        name: "winter".into(),
        marking: Some(Marking::Amber),
        imported_at: Some(at("2026-12-30T10:00:00Z")),
        records: 7,
        statements: 2,
        mentions: 3,
        retired: false,
    };
    let removed = IntelSourceRow {
        marking: None,
        imported_at: None,
        retired: true,
        ..source.clone()
    };
    add("IntelSourceRow", v(&source));
    add("IntelSourceRow", v(&removed));
    let sources = vec![source, removed];
    add(
        "IntelSourcesOutcome",
        v(IntelSourcesOutcome {
            database: db(),
            sources,
        }),
    );
    let removal = RemoveIntelOutcome {
        database: db(),
        source: "winter".into(),
        retired: true,
    };
    add("RemoveIntelOutcome", v(removal));
    add(
        "SyncIntelOutcome",
        v(SyncIntelOutcome {
            marking: None,
            ..intel.clone()
        }),
    );
    add("Listed", v(ids("T9999")));
    add("OnlyHere", v(only_here));
    for replaced_by in [None, Some("T1059.001")] {
        add("RetiredId", v(retired(replaced_by)));
    }
    for marking in [
        Marking::Clear,
        Marking::Green,
        Marking::Amber,
        Marking::Unknown,
        Marking::AmberStrict,
        Marking::Red,
    ] {
        add("Marking", v(marking));
    }
    let run = RunOutcome {
        database: db(),
        run_id: "run-1".into(),
        actor: "alice".into(),
        concept_id: "playbooks/hello".into(),
        extensions: strings(&["cyber"]),
        execution: executions().remove(0),
        lifecycle: None,
        revoked_scopes: vec![],
    };
    let check = |outcome, exit_code, timed_out| CheckOutcome {
        database: db(),
        actor: "alice".into(),
        run_id: "run-2".into(),
        observation: "mem/obs/1".into(),
        name: "unit".into(),
        outcome,
        exit_code,
        timed_out,
    };
    let checks = [
        check(CallOutcome::Ok, Some(0), false),
        check(CallOutcome::Error, None, true),
    ];
    for outcome in &checks {
        add("CheckOutcome", v(outcome));
    }
    let results = [
        JobResult::TypedbUp(ups[0].clone()),
        JobResult::TypedbDown(downs[0].clone()),
        JobResult::ModelFetch(fetches[0].clone()),
        JobResult::SyncOkf(okf),
        JobResult::SyncStix(stix),
        JobResult::SyncSensors(sensors),
        JobResult::PlaybookRun(Box::new(run)),
        JobResult::Check(checks[0].clone()),
        JobResult::SyncIntel(Box::new(intel)),
    ];
    for result in &results {
        add("JobResult", v(result));
    }

    for code in [ErrorCode::InvalidInput, ErrorCode::Internal] {
        add("ErrorCode", v(code));
    }
    let failure = ErrorEnvelope {
        code: ErrorCode::InvalidInput,
        field: Some("path".into()),
        message: "the path is not allowed".into(),
        details: Some(json!({"reason": "outside"})),
    };
    add("ErrorEnvelope", v(&failure));
    add(
        "ErrorEnvelope",
        v(ErrorEnvelope {
            code: ErrorCode::Internal,
            field: None,
            message: "the job's work panicked".into(),
            details: None,
        }),
    );

    for kind in [
        JobKind::TypedbUp,
        JobKind::TypedbDown,
        JobKind::ModelFetch,
        JobKind::SyncOkf,
        JobKind::SyncStix,
        JobKind::SyncSensors,
        JobKind::SyncIntel,
        JobKind::PlaybookRun,
        JobKind::Check,
    ] {
        add("JobKind", v(kind));
    }
    for status in [
        JobStatus::Queued,
        JobStatus::Running,
        JobStatus::Succeeded,
        JobStatus::Failed,
        JobStatus::Cancelled,
    ] {
        add("JobStatus", v(status));
    }
    let record = |kind, database: Option<String>, state| JobRecord {
        id: JobId::new(),
        kind,
        database,
        state,
    };
    let (created, started, finished) = (
        at("2026-12-03T10:00:00Z"),
        at("2026-12-03T10:00:01Z"),
        at("2026-12-03T10:00:09Z"),
    );
    let records = [
        record(
            JobKind::PlaybookRun,
            Some(db()),
            JobState::Queued {
                created_at: created,
            },
        ),
        record(
            JobKind::SyncOkf,
            Some(db()),
            JobState::Running {
                created_at: created,
                started_at: started,
            },
        ),
        record(
            JobKind::ModelFetch,
            None,
            JobState::Succeeded {
                created_at: created,
                started_at: started,
                finished_at: finished,
                result: results[2].clone(),
            },
        ),
        record(
            JobKind::SyncOkf,
            Some(db()),
            JobState::Failed {
                created_at: created,
                started_at: Some(started),
                finished_at: finished,
                error: failure.clone(),
            },
        ),
        record(
            JobKind::PlaybookRun,
            Some(db()),
            JobState::Failed {
                created_at: created,
                started_at: None,
                finished_at: finished,
                error: failure,
            },
        ),
        record(
            JobKind::PlaybookRun,
            Some(db()),
            JobState::Cancelled {
                created_at: created,
                started_at: Some(started),
                finished_at: finished,
            },
        ),
        record(
            JobKind::SyncOkf,
            Some(db()),
            JobState::Cancelled {
                created_at: created,
                started_at: None,
                finished_at: finished,
            },
        ),
        record(
            JobKind::PlaybookRun,
            Some(db()),
            JobState::Succeeded {
                created_at: created,
                started_at: started,
                finished_at: finished,
                result: results[6].clone(),
            },
        ),
    ];
    assert!(
        records.last().is_some_and(|r| r.summary().run_id.is_some()),
        "the last job record is a succeeded playbook run"
    );
    for r in &records {
        add("JobRecord", v(r));
    }
    for result in &results {
        add(
            "JobRecord",
            v(record(
                JobKind::TypedbUp,
                None,
                JobState::Succeeded {
                    created_at: created,
                    started_at: started,
                    finished_at: finished,
                    result: result.clone(),
                },
            )),
        );
    }
    for r in &records {
        add("JobSummary", v(r.summary()));
    }
    add(
        "JobList",
        v(JobList {
            jobs: records.iter().map(JobRecord::summary).collect(),
        }),
    );
    add("JobList", v(JobList { jobs: Vec::new() }));

    for kind in [
        BundleKind::Okf,
        BundleKind::Stix,
        BundleKind::Sensors,
        BundleKind::Intel,
    ] {
        add("BundleKind", v(kind));
    }
    let model = || "BAAI/bge-large-en-v1.5@abc".to_string();
    let file = || "model.safetensors".to_string();
    let events = [
        RuntimeEventView::BringingUpTypeDb {
            version: "3.16.0-rc1".into(),
            address: "127.0.0.1:1729".into(),
        },
        RuntimeEventView::DownloadingTypeDb {
            version: "3.16.0-rc1".into(),
            archive: "typedb.tar.gz".into(),
            url: "https://example.invalid/typedb.tar.gz".into(),
        },
        RuntimeEventView::ParsingBundle {
            kind: BundleKind::Okf,
            path: "/bundles/x".into(),
        },
        RuntimeEventView::BundleConceptsFound {
            kind: BundleKind::Stix,
            count: 6,
            bundle_name: bundle(),
            database: db(),
        },
        RuntimeEventView::StixLinking {
            typed: 4,
            requirements: 2,
        },
        RuntimeEventView::BundleWarning {
            message: "skipped notes/x.md".into(),
        },
        RuntimeEventView::SyncCompleted {
            result: sync_result(),
        },
        RuntimeEventView::SensorNotice {
            message: "unused data component".into(),
        },
        RuntimeEventView::FetchingModel {
            model_id: model(),
            dest: "/models/bge".into(),
            mirror: Some("https://mirror.invalid".into()),
            source: "https://mirror.invalid".into(),
        },
        RuntimeEventView::FetchingModel {
            model_id: model(),
            dest: "/models/bge".into(),
            mirror: None,
            source: "https://huggingface.co".into(),
        },
        RuntimeEventView::FetchingModelFile {
            filename: file(),
            url: "https://huggingface.co/x".into(),
        },
        RuntimeEventView::ModelFileProgress {
            filename: file(),
            received: 1024,
            total: Some(4096),
        },
        RuntimeEventView::ModelFileProgress {
            filename: file(),
            received: 1024,
            total: None,
        },
        RuntimeEventView::ModelFileVerified { filename: file() },
        RuntimeEventView::ModelFileHashed {
            filename: file(),
            sha256: "ab".repeat(32),
        },
        RuntimeEventView::ModelFetchEnded,
        RuntimeEventView::DatabaseDropped { database: db() },
        RuntimeEventView::ExecutingPlaybook {
            concept_id: "playbooks/hello".into(),
        },
        RuntimeEventView::PlaybookResolved {
            concept_id: "playbooks/hello".into(),
            extensions: strings(&["cyber"]),
            engine: "boa".into(),
        },
        RuntimeEventView::PlaybookLog {
            line: "hello".into(),
        },
        RuntimeEventView::PlaybookLogsTruncated {
            limit_bytes: 65536,
            limit_lines: 1000,
        },
    ];
    for event in &events {
        add("RuntimeEventView", v(event));
    }
    let frames = [
        JobFrame::Progress {
            event: events[5].clone(),
        },
        JobFrame::State {
            record: records[1].clone(),
        },
        JobFrame::Result {
            record: records[2].clone(),
        },
        JobFrame::Error {
            record: records[3].clone(),
        },
        JobFrame::Cancelled {
            record: records[5].clone(),
        },
    ];
    for (seq, frame) in (1..).zip(frames) {
        add("JobEvent", v(JobEvent { seq, frame }));
    }
    out
}

#[test]
fn every_response_type_matches_its_schema() {
    let components = components();
    let mut failures = Vec::new();
    for (name, value) in fixtures() {
        let validator = validator(&components, name);
        for e in errors(&validator, &value) {
            failures.push(format!("{name}: {e}\n  value: {value}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The component names `schema` references, directly or through other components.
fn reachable(
    schema: &Value,
    components: &serde_json::Map<String, Value>,
    seen: &mut BTreeSet<String>,
) {
    match schema {
        Value::Object(map) => {
            if let Some(target) = map.get("$ref").and_then(Value::as_str) {
                let name = target
                    .strip_prefix(COMPONENTS_PATH)
                    .unwrap_or_else(|| panic!("a reference outside the components: {target}"));
                if seen.insert(name.to_string()) {
                    let component = components
                        .get(name)
                        .unwrap_or_else(|| panic!("a reference to a missing component: {name}"));
                    reachable(component, components, seen);
                }
            }
            for value in map.values() {
                reachable(value, components, seen);
            }
        }
        Value::Array(items) => {
            for item in items {
                reachable(item, components, seen);
            }
        }
        _ => {}
    }
}

/// Whether `schema` is a bare string, integer, number or boolean with no enumeration
/// or alternatives, which any value of that type satisfies.
fn plain_scalar(schema: &Value) -> bool {
    let scalar = matches!(
        schema["type"].as_str(),
        Some("string" | "integer" | "number" | "boolean")
    );
    scalar
        && ["enum", "oneOf", "anyOf", "const"]
            .iter()
            .all(|key| schema.get(key).is_none())
}

#[test]
fn every_response_schema_has_a_fixture() {
    let doc = openapi();
    let doc = doc.as_json();
    let all = self::components();
    let mut reached = BTreeSet::new();
    for item in doc["paths"].as_object().unwrap().values() {
        for op in item.as_object().unwrap().values() {
            for (status, response) in op["responses"].as_object().unwrap() {
                if status.starts_with('2') {
                    reachable(response, &all, &mut reached);
                }
            }
        }
    }
    assert!(!reached.is_empty());
    let named: BTreeSet<&str> = fixtures().iter().map(|(name, _)| *name).collect();
    let missing: Vec<&String> = reached
        .iter()
        .filter(|name| !plain_scalar(&all[name.as_str()]) && !named.contains(name.as_str()))
        .collect();
    assert!(missing.is_empty(), "no fixture for {missing:?}");

    let unknown: Vec<&&str> = named.iter().filter(|n| !all.contains_key(**n)).collect();
    assert!(
        unknown.is_empty(),
        "fixtures name no component: {unknown:?}"
    );
}

fn deserializes<T: DeserializeOwned>(value: &Value) -> Result<(), String> {
    serde_json::from_value::<T>(value.clone())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

type Deserializes = fn(&Value) -> Result<(), String>;

/// One example of every request body, with the deserializer of its Rust type.
fn request_examples() -> Vec<(&'static str, Value, Deserializes)> {
    vec![
        (
            "QueryBody",
            json!({"tql": "match $c isa concept;", "limit": 10}),
            deserializes::<QueryBody>,
        ),
        (
            "RecallBody",
            json!({
                "text": "what changed",
                "as_of": "2026-12-01T10:00:00Z",
                "known_at": "2026-12-02T10:00:00Z",
                "max_chunks": 5,
                "min_tier": "tool-derived",
                "edge_kind": "technique-detection",
                "exclude_contested": true,
            }),
            deserializes::<RecallBody>,
        ),
        (
            "EpisodeBody",
            json!({"text": "saw a thing", "event_time": "2026-12-01T10:00:00Z"}),
            deserializes::<EpisodeBody>,
        ),
        (
            "IngestBody",
            json!({
                "messages": [{"text": "it rained", "author": "ana", "at": "2026-12-01T10:00:00Z"}],
                "candidates": [{"text": "it is wet", "from": [0], "confidence": 0.7}],
                "visibility": "team",
            }),
            deserializes::<IngestBody>,
        ),
        (
            "BeliefBody",
            json!({
                "text": "a belief",
                "evidence": ["e-1"],
                "method": "human-assertion",
                "confidence": 0.9,
                "valid_from": "2026-12-01T10:00:00Z",
                "valid_to": "2026-12-02T10:00:00Z",
                "visibility": "team",
                "proceed": false,
                "replaces": "b-0",
            }),
            deserializes::<BeliefBody>,
        ),
        (
            "EndBody",
            json!({
                "reason": "corrected",
                "effective_at": "2026-12-01T10:00:00Z",
                "successor": {
                    "text": "a better belief",
                    "method": "human-assertion",
                    "confidence": 0.8,
                    "evidence": ["e-1"],
                    "valid_from": "2026-12-01T10:00:00Z",
                    "valid_to": "2026-12-02T10:00:00Z",
                    "visibility": "team",
                },
                "same_claim": false,
                "max_entrenchment": "tool-derived",
            }),
            deserializes::<EndBody>,
        ),
        (
            "WithdrawBody",
            json!({"reason": "ended by mistake"}),
            deserializes::<WithdrawBody>,
        ),
        (
            "CheckBody",
            json!({"name": "unit"}),
            deserializes::<CheckBody>,
        ),
        (
            "AnomalyBody",
            json!({"claims": ["b-1", "b-2"]}),
            deserializes::<AnomalyBody>,
        ),
        (
            "RestsOnBody",
            json!({"resting": "b-2", "assumptions": ["b-1"]}),
            deserializes::<RestsOnBody>,
        ),
        (
            "ClaimBody",
            json!({
                "logic_id": "detections/x",
                "technique_id": "T1059",
                "method": "external-tool",
                "confidence": 0.7,
                "evidence": ["e-1"],
            }),
            deserializes::<ClaimBody>,
        ),
        (
            "DispositionBody",
            json!({
                "logic_id": "detections/x",
                "verdict": "false-positive",
                "method": "human-assertion",
                "evidence": ["e-1"],
            }),
            deserializes::<DispositionBody>,
        ),
        (
            "PromoteClaimBody",
            json!({
                "belief_id": "b-1",
                "method": "external-tool",
                "confidence": 0.9,
                "evidence": ["e-1"],
                "reason": "confirmed against the alert",
            }),
            deserializes::<PromoteClaimBody>,
        ),
        (
            "RecordFindingBody",
            json!({
                "procedure_id": "procedures/schtasks-remote",
                "hunt_id": "hunts/tasks",
                "platform": "Windows",
                "outcome": "not-observed",
                "from": "2026-11-01",
                "to": "2026-11-30T23:59:59Z",
                "location": "servers",
                "log_sources": ["WinEventLog:Security"],
                "not_examined": "workstations",
                "method": "external-tool",
                "confidence": 0.9,
                "evidence": ["e-1"],
            }),
            deserializes::<RecordFindingBody>,
        ),
        (
            "ReviseFindingBody",
            json!({
                "belief_id": "b-1",
                "platform": "Windows",
                "outcome": "inconclusive",
                "from": "2026-11-02",
                "to": "2026-11-29",
                "location": "domain controllers",
                "log_sources": ["WinEventLog:Security"],
                "inconclusive_because": "the log was cut",
                "method": "human-assertion",
                "confidence": 0.7,
                "evidence": ["e-1"],
                "reason": "the log was cut on the 3rd",
            }),
            deserializes::<ReviseFindingBody>,
        ),
        (
            "ReviseDispositionBody",
            json!({
                "belief_id": "b-1",
                "verdict": "true-positive",
                "method": "human-assertion",
                "evidence": ["e-1"],
                "reason": "the analyst reopened the alert",
            }),
            deserializes::<ReviseDispositionBody>,
        ),
        (
            "OkfSyncBody",
            json!({"path": "/abs/bundle", "database": "ops"}),
            deserializes::<OkfSyncBody>,
        ),
        (
            "StixSyncBody",
            json!({"path": "/abs/attack.json", "bundle_name": "attack"}),
            deserializes::<StixSyncBody>,
        ),
        (
            "SensorsSyncBody",
            json!({"path": "/abs/sensors.yaml", "bundle_name": "sensors"}),
            deserializes::<SensorsSyncBody>,
        ),
        (
            "IntelSyncBody",
            json!({"path": "/abs/report.json", "source": "winter"}),
            deserializes::<IntelSyncBody>,
        ),
        (
            "PermissionBody",
            json!({"scope": "mem:assert", "allowed": false}),
            deserializes::<PermissionBody>,
        ),
        (
            "ConceptFileBody",
            json!({"bundle": "rig", "text": "---\ntype: playbook\n---\n", "revision": "0".repeat(64)}),
            deserializes::<ConceptFileBody>,
        ),
        (
            "RunBody",
            json!({"args": {"logic_id": "detections/x", "limit": 3}, "as_human": true}),
            deserializes::<RunBody>,
        ),
    ]
}

#[test]
fn every_request_example_validates_and_deserializes() {
    let components = components();
    let examples = request_examples();
    let mut failures = Vec::new();
    for (name, value, deserialize) in &examples {
        let validator = validator(&components, name);
        for e in errors(&validator, value) {
            failures.push(format!("{name} schema: {e}"));
        }
        if let Err(e) = deserialize(value) {
            failures.push(format!("{name} deserialize: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    let bodies = request_body_schemas(openapi().as_json());
    let covered: BTreeSet<String> = examples.iter().map(|(n, ..)| n.to_string()).collect();
    assert_eq!(bodies, covered, "request bodies and examples differ");
}

/// The name of every component a request body references.
fn request_body_schemas(doc: &Value) -> BTreeSet<String> {
    let mut bodies = BTreeSet::new();
    for item in doc["paths"].as_object().unwrap().values() {
        for op in item.as_object().unwrap().values() {
            if let Some(body) = op.get("requestBody") {
                let target = body["content"]["application/json"]["schema"]["$ref"]
                    .as_str()
                    .expect("a request body references a component");
                bodies.insert(target.trim_start_matches(COMPONENTS_PATH).to_string());
            }
        }
    }
    bodies
}

/// The names in `schema`'s `required` list.
fn required_names(schema: &Value) -> BTreeSet<&str> {
    schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

#[test]
fn no_optional_request_property_carries_a_default() {
    let doc = openapi().as_json().clone();
    let bodies = request_body_schemas(&doc);
    assert_eq!(bodies.len(), 23, "request bodies: {bodies:?}");
    let mut offenders = Vec::new();
    for name in &bodies {
        let schema = &doc["components"]["schemas"][name];
        let required = required_names(schema);
        for (prop, p) in schema["properties"].as_object().into_iter().flatten() {
            if !required.contains(prop.as_str()) && p.get("default").is_some() {
                offenders.push(format!("{name}.{prop}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "optional request properties with a default: {offenders:?}"
    );
}

#[test]
fn every_write_body_accepts_its_required_fields_alone() {
    let components = components();
    let mut failures = Vec::new();
    for (name, example, deserialize) in request_examples() {
        if ![
            "IngestBody",
            "BeliefBody",
            "EndBody",
            "WithdrawBody",
            "RecallBody",
            "RunBody",
            "ClaimBody",
            "DispositionBody",
            "PromoteClaimBody",
            "ReviseDispositionBody",
            "RecordFindingBody",
            "ReviseFindingBody",
        ]
        .contains(&name)
        {
            continue;
        }
        let required = required_names(&components[name]);
        let mut minimal = example.clone();
        minimal
            .as_object_mut()
            .unwrap()
            .retain(|k, _| required.contains(k.as_str()));
        assert_ne!(minimal, example, "{name}'s example sets no optional field");
        for e in errors(&validator(&components, name), &minimal) {
            failures.push(format!("{name} schema: {e}"));
        }
        if let Err(e) = deserialize(&minimal) {
            failures.push(format!("{name} deserialize: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn required_fields_match_the_wire() {
    let components = components();
    let fixtures = fixtures();
    for name in [
        "ExecutionOutcome",
        "RunOutcome",
        "PlaybookLifecycle",
        "BeliefRow",
        "PlaybookSummary",
        "BundleInfo",
        "ConceptRow",
        "ConceptDetail",
        "Citation",
        "LinkedBelief",
        "ConfiguredCheck",
    ] {
        let values: Vec<&Value> = fixtures
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .collect();
        assert!(!values.is_empty(), "no fixture for {name}");
        let mut always: BTreeSet<&String> = values[0].as_object().unwrap().keys().collect();
        for value in &values[1..] {
            let keys: BTreeSet<&String> = value.as_object().unwrap().keys().collect();
            always = always.intersection(&keys).copied().collect();
        }
        let required: BTreeSet<&str> = components[name]["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} has no required list"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let missing: Vec<&&String> = always
            .iter()
            .filter(|k| !required.contains(k.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "{name}: always serialized but not required: {missing:?}"
        );
    }
}

#[test]
fn every_route_the_app_serves_is_documented() {
    let served: BTreeSet<(String, String)> = registered_routes()
        .into_iter()
        .map(|(m, p)| (m.as_str().to_ascii_lowercase(), p.to_string()))
        .collect();
    assert_eq!(served.len(), registered_routes().len(), "a route repeats");
    for (_, path) in &served {
        assert!(
            path.starts_with("/api/v1/"),
            "{path} is outside the version"
        );
    }

    let doc = openapi();
    let mut documented = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (path, item) in doc.as_json()["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            documented.insert((method.clone(), path.clone()));
            let id = op["operationId"].as_str().expect("an operationId");
            assert!(ids.insert(id.to_string()), "operationId {id} repeats");
        }
    }
    assert_eq!(served, documented);
}

#[test]
fn the_validator_refuses_what_the_wire_never_sends() {
    let components = components();
    let row = &fixtures()
        .into_iter()
        .find(|(n, _)| *n == "BeliefRow")
        .unwrap()
        .1;
    let row_check = validator(&components, "BeliefRow");
    assert!(errors(&row_check, row).is_empty());
    for (key, bad) in [
        ("state", json!("Asserted")),
        ("recorded_from", json!("yesterday")),
        ("holds_now", json!(null)),
    ] {
        let mut wrong = row.clone();
        wrong[key] = bad;
        assert!(!errors(&row_check, &wrong).is_empty(), "{key}: {wrong}");
    }
    let mut missing = row.as_object().unwrap().clone();
    missing.remove("owners");
    assert!(!errors(&row_check, &Value::Object(missing)).is_empty());

    for (name, key) in [
        ("BeliefRow", "owner"),
        ("ExecutionOutcome", "failures"),
        ("PlaybookSummary", "timeout"),
        ("QueryOutcome", "row"),
        ("ConceptValue", "label_"),
    ] {
        let (_, fixture) = fixtures().into_iter().find(|(n, _)| *n == name).unwrap();
        let check = validator(&components, name);
        assert!(errors(&check, &fixture).is_empty(), "{name}");
        let mut extra = fixture.clone();
        extra[key] = json!("x");
        let refused = errors(&check, &extra);
        assert!(
            refused.len() == 1
                && refused[0].contains("Unevaluated properties")
                && refused[0].contains(&format!("'{key}'")),
            "{name}.{key} must be refused only as undeclared: {refused:?}"
        );
    }

    let execution = &components["ExecutionOutcome"];
    let required = execution["required"].as_array().unwrap();
    assert!(required.contains(&json!("success")), "{execution}");
}

#[test]
fn optional_and_required_kebab_enums_keep_their_wire_shape() {
    let doc = openapi();
    let schemas = &doc.as_json()["components"]["schemas"];
    let requires = |schema: &Value, key: &str| {
        let required = schema["required"].as_array().expect("a required list");
        required.contains(&json!(key))
    };

    for name in ["BeliefRow", "TierCounts"] {
        let row = &schemas[name];
        assert!(requires(row, "entrenchment"), "{row}");
        let tier = &row["properties"]["entrenchment"];
        assert_eq!(tier["type"], "string", "{name}: {tier}");
        assert_eq!(
            tier["enum"],
            json!(["llm", "tool-derived", "user-stated"]),
            "{name}: {tier}"
        );
    }

    let row = &schemas["BeliefListRow"];
    assert!(requires(row, "undermined"), "{row}");
    let undermined = &row["properties"]["undermined"];
    assert_eq!(
        undermined["type"],
        json!(["string", "null"]),
        "{undermined}"
    );
    assert_eq!(
        undermined["enum"],
        json!(["refuted", "expired", null]),
        "{undermined}"
    );

    // The messages are a list's own, and only when it is asked for them.
    for field in ["messages", "other_sources"] {
        assert!(row["properties"][field].is_object(), "{field}: {row}");
        assert!(!requires(row, field), "{field}: {row}");
        assert!(
            schemas["BeliefCard"]["properties"][field].is_null(),
            "{field}"
        );
    }

    let check = &schemas["CheckResult"];
    assert!(
        !check["required"]
            .as_array()
            .unwrap()
            .contains(&json!("fix")),
        "{check}"
    );
    assert_eq!(check["properties"]["fix"]["type"], "string", "{check}");
}
