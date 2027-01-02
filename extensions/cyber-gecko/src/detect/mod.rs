//! Detection-engineering host imports, backed by the epistemic substrate and the
//! graph (not fabricated).
//!
//! These functions need graph reads and the belief-write path, which the plain
//! synchronous [`GeckoExtension::call_import`] seam cannot supply. They are
//! dispatched instead through [`cyber_extension_callback`], a host bridge wired at
//! run time (parallel to mem's `mem.*` bridge) that captures a read-only
//! [`GraphSnapshots`], a [`LedgerEdgeWriter`] bound to cyber-gecko's declared belief
//! edges, and the host-minted [`RunContext`]. `coverage_gaps`, `blinded`,
//! `recommend_sources`, `precision`, `procedures`, `findings`, `threats`, `threat`, `reports` and `report` each answer from one
//! snapshot per call, so a sync landing mid-call is not half seen; `claim`, `promote_claim`,
//! `disposition`, `revise_disposition`, `record_finding` and `revise_finding` read the
//! store.
//! Every write is a belief committed atomically with its edges; the bridge holds no
//! raw graph write path.
//!
//! The same functions are a typed API for a host that calls them directly: each
//! takes a request checked before any I/O ([`ClaimRequest`], [`PromoteClaimRequest`],
//! [`DispositionRequest`], [`ReviseDispositionRequest`], [`RecordFindingRequest`],
//! [`ReviseFindingRequest`], [`PrecisionRequest`]) and returns a serde report or a
//! [`DetectError`]. The bridge parses a playbook's JSON into those requests and returns the
//! reports as JSON.
//!
//! - `claim` asserts a detection belief with a `technique-detection` edge to its
//!   logic and technique. A claim on a retired technique is refused, naming the
//!   live end of its `revoked-by` chain when it has one. A claim may also name the
//!   procedure through which the logic detects the technique, in a `claim-procedure`
//!   edge that keeps the procedure's `definition-hash` of the time.
//! - `promote_claim` revises a current claim the caller may see, at a new method,
//!   confidence or visibility: it ends the claim with a successor on the claim's own
//!   logic and technique, over the same window, which keeps its visible assumptions, the
//!   procedure it names and what depends on it. It can also name a procedure for a claim
//!   without one, or confirm the claim's own as it is now defined. A claim whose technique is no longer live is refused, naming the technique's live
//!   replacements; it is never moved onto another technique.
//! - `disposition` records an analyst verdict as a belief with an
//!   `alert-disposition` edge carrying the verdict, so `precision` can count it.
//! - `revise_disposition` revises a current verdict the caller may see: it ends the
//!   verdict with a successor on the verdict's own logic, over the same window, at the
//!   request's verdict, method and visibility, resting on each assumption of the old
//!   verdict that the caller may see.
//! - `record_finding` records what a search for one procedure found, on one platform in a
//!   stated scope: that it was seen, that it was not, or that nothing can be said. The text
//!   is written from the typed fields, with every gap they show. A finding other than a
//!   sighting needs a hunt that lists the procedure, and a clean one a log source that can
//!   show it and that the sensor file does not say is missing.
//! - `revise_finding` revises a current finding the caller may see: it ends the finding with
//!   a successor on the same procedure, with the ATT&CK ids and the definition hash the
//!   finding was made with. It can name a hunt for a finding without one.
//! - A human's run names the method of what it writes. The host decides an agent's from
//!   the evidence, so a method in an agent's run is refused.
//! - The reads count only the claims and verdicts the reading actor may see: those
//!   with `team` visibility, and the actor's own. A claim or verdict is
//!   written `private` unless its request names a visibility.
//! - `coverage_gaps` lists the live techniques (not retired, revoked or deprecated)
//!   with no visible claim holding now. Each listed technique carries its live
//!   `tactics`, and one with live sub-techniques carries `sub_techniques`: how many
//!   are claimed, of how many. `by_tactic` gives each live tactic's live technique
//!   count, its gap count and its gaps.
//! - `blinded` checks each visible claim holding now against ATT&CK's detection model
//!   and the synced sensor files. A claim's technique has detection strategies, each
//!   carried out by one analytic per platform, and an analytic reads log sources for
//!   the data components its requirements name. On each platform a sensor file
//!   declares, the claim is *covered* when one of the technique's live analytics
//!   there can run (it has a requirement, and a live sensor on that platform collects
//!   each requirement's log source or covers its component as a fallback), *blind*
//!   when none can, and *unassessed* when ATT&CK gives no live analytic there or the
//!   technique itself is retired, revoked or deprecated. The `telemetry` module
//!   evaluates this host-side. The report lists each claim with a blind or
//!   unassessed platform, what each blind analytic lacks (grouped by log source), and
//!   the sensors' fallback components that match no live data component. A claim on
//!   a retired technique also carries its `retired_technique` id and `replaced_by`,
//!   the attack-id of its live replacement or null. A graph with no sensor file or
//!   no detection strategies is an error, never an empty report.
//! - `recommend_sources` turns the blind claims into an ordered list of ATT&CK log
//!   sources to add. Each step adds one analytic's remaining missing log sources on
//!   one platform, chosen greedily for the most (claim, platform) pairs unblinded per
//!   new source. Claims no log source can fix are listed with a reason:
//!   `no-requirements` when every live analytic there names no live log source, and
//!   `no-analytic` when the platform is unassessed. It errors on the same graphs as
//!   `blinded`.
//! - `precision` counts the visible dispositions in a time window and computes
//!   true-positive precision host-side.
//! - `procedures` lists the stored procedures, or those of one technique, live or retired,
//!   each with the visible claims on it and its latest visible findings at a point; the
//!   procedures themselves are always as currently synced. A technique's list also holds the claims on it that name no
//!   procedure, and says that its other ways are unknown: it holds what was written down.
//! - `findings` lists the visible findings of one procedure, technique or hunt at a point,
//!   each with its scope and its age. A technique's are those made on it, whatever its
//!   procedures list now. By technique or hunt it also names the procedures without one.
//! - `threats` finds the groups, threat actors, campaigns and software that a name or an id
//!   matches, or that use a technique, themselves or through a campaign attributed to them.
//! - `threat` reads one of them: each technique it uses, how it is linked to it, the visible
//!   claims on it at a point, what the sensors can show, and the procedures tied to it with
//!   their findings. What only its software can do is counted, and listed when asked for.
//! - `reports` lists the intelligence sources, or those with a name, an id, a CVE id or an
//!   indicator's value, each with its marking and how much it holds.
//! - `report` reads one of them whole: all it holds and states, who else has each thing, and
//!   for each technique what `threat` shows.
//! - `flow` reads the Attack Flow that one of them holds, step by step, with where its activity
//!   could first be seen here and which ends can be reached unseen.
//!
//! [`GeckoExtension::call_import`]: gecko_extension_api::GeckoExtension::call_import

mod catalog;
mod claim_procedure;
mod claims;
mod detections;
mod error;
mod finding;
mod findings_read;
mod flow;
mod held;
mod hops;
mod links;
mod matrix;
mod navigator;
mod neighborhood;
mod overlay;
mod paths;
mod point;
mod procedures_read;
mod recommend;
mod related;
mod report;
mod request;
mod sensors_read;
mod source_report;
mod source_reports;
mod telemetry;
mod telemetry_map;
#[cfg(test)]
pub(crate) mod testing;
mod threat;
mod threats;

pub(crate) use catalog::datetime;
pub use catalog::stix_catalog;
use claim_procedure::{Claimable, PROCEDURE_FETCH};
pub use detections::{MAX_DISPOSITIONS, MAX_ENDED_CLAIMS, detection, detections};
pub use error::DetectError;
pub use finding::{record_finding, revise_finding};
pub use findings_read::findings;
pub use flow::{flow, flow_with};
pub use matrix::{MatrixRequest, matrix};
pub use navigator::{
    LAYER_VERSION, NAVIGATOR_VERSION, NavigatorFilters, NavigatorLayer, NavigatorLegendItem,
    NavigatorMetadata, NavigatorTechnique, NavigatorVersions, layer,
};
pub use neighborhood::neighborhood;
pub use procedures_read::procedures;
pub use report::*;
pub use request::{
    CatalogFilter, CatalogKey, CatalogRequest, ClaimRequest, DEFAULT_MAX_EDGES, DEFAULT_MAX_NODES,
    DEFAULT_REPORTS, DEFAULT_STIX_PAGE, DEFAULT_THREATS, DEFAULT_WINDOW_SECONDS, Derived,
    DetectionVerdict, DispositionRequest, EdgeKind, FindingFields, FindingOutcome, FindingsBy,
    Hops, MAX_MAX_EDGES, MAX_MAX_NODES, MAX_REPORTS, MAX_REPORTS_TEXT, MAX_SEED_ID_LEN,
    MAX_STIX_PAGE, MAX_STIX_TEXT, MAX_THREATS, MAX_WINDOW_SECONDS, MIN_MAX_NODES,
    NeighborhoodRequest, PrecisionRequest, PrecisionWindow, ProceduresRequest, PromoteClaimRequest,
    RecordFindingRequest, ReportRequest, ReportsRequest, ReviseDispositionRequest,
    ReviseFindingRequest, StixKind, TelemetryMapRequest, ThreatRequest, ThreatsRequest,
};
pub use sensors_read::sensors;
pub use source_report::{report, report_with};
pub use source_reports::{reports, reports_with};
pub(crate) use telemetry::strings;
use telemetry::{
    AnalyticCheck, PairTelemetry, PlatformStatus, RequirementCheck, RequirementStatus,
};
pub use telemetry_map::telemetry_map;
pub use threat::{threat, threat_with};
pub use threats::{threats, threats_with};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use gecko_extension_api::ledger::clauses::holds;
use gecko_extension_api::ledger::{
    ActorClass, Audience, Draft, EdgedEnd, EndRequest, Ended, LedgerEdgeWriter, Method, Tier,
};
use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{
    ActorId, BeliefEdge, BitemporalPoint, DateTime, ExtensionCallback, GraphReader, GraphSnapshots,
    GraphValue, MemId, RunContext,
};
use serde_json::Value;

use crate::intel::read::Access;

const CYBER_EXT: &str = "cyber-gecko";
/// The detect functions a playbook may call through the bridge.
#[doc(hidden)]
pub const DETECT_FNS: [&str; 17] = [
    "claim",
    "promote_claim",
    "disposition",
    "revise_disposition",
    "record_finding",
    "revise_finding",
    "coverage_gaps",
    "blinded",
    "recommend_sources",
    "precision",
    "procedures",
    "findings",
    "threats",
    "threat",
    "reports",
    "report",
    "flow",
];

/// Wraps `base` so cyber-gecko's detect host imports reach the read-only `graph`,
/// each detect read through one snapshot of it, and the belief-edge writer `edges`.
/// Every other extension call falls through to `base`. A run with a person's authority reads
/// every intelligence source, and an agent's the restricted ones only with
/// `agents_read_restricted`, the owner's setting.
///
/// This is the sync→async seam: the sandbox host-call bridge is synchronous but
/// the graph and writer are async, so each detect call is driven to completion on
/// the ambient multi-thread runtime via `block_in_place` + `block_on` (the same
/// mechanism the mem bridge uses; requires the multi-thread runtime the binary
/// and sandbox already run on).
pub fn cyber_extension_callback(
    graph: Arc<dyn GraphSnapshots>,
    edges: Arc<dyn LedgerEdgeWriter>,
    ctx: RunContext,
    agents_read_restricted: bool,
    base: ExtensionCallback,
) -> ExtensionCallback {
    let access = Access::of(ctx.class, agents_read_restricted);
    let handle = tokio::runtime::Handle::current();
    Arc::new(move |ext_name: &str, func_name: &str, args: Value| {
        if ext_name == CYBER_EXT && DETECT_FNS.contains(&func_name) {
            let graph = graph.clone();
            let edges = edges.clone();
            let ctx = ctx.clone();
            let func = func_name.to_string();
            return tokio::task::block_in_place(|| {
                handle.block_on(dispatch(
                    graph.as_ref(),
                    edges.as_ref(),
                    &ctx,
                    access,
                    &func,
                    args,
                ))
            });
        }
        base(ext_name, func_name, args)
    })
}

/// A detect call decoded from a playbook's JSON args, before any I/O.
enum DetectCall {
    Claim(ClaimRequest),
    PromoteClaim(PromoteClaimRequest),
    Disposition(DispositionRequest),
    ReviseDisposition(ReviseDispositionRequest),
    RecordFinding(RecordFindingRequest),
    ReviseFinding(ReviseFindingRequest),
    CoverageGaps,
    Blinded,
    RecommendSources,
    Precision(PrecisionRequest),
    /// The point is that of the call when neither time is given.
    Procedures {
        req: ProceduresRequest,
        as_of: Option<DateTime>,
        known_at: Option<DateTime>,
    },
    /// As for `Procedures`.
    Findings {
        by: FindingsBy,
        as_of: Option<DateTime>,
        known_at: Option<DateTime>,
    },
    Threats(ThreatsRequest),
    /// As for `Procedures`.
    Threat {
        req: ThreatRequest,
        as_of: Option<DateTime>,
        known_at: Option<DateTime>,
    },
    Reports(ReportsRequest),
    Report {
        req: ReportRequest,
        as_of: Option<DateTime>,
        known_at: Option<DateTime>,
    },
    /// As for `Report`, whose source it is.
    Flow {
        req: ReportRequest,
        as_of: Option<DateTime>,
        known_at: Option<DateTime>,
    },
}

/// The argument names the detect function `func` accepts, or `None` for a function
/// the bridge does not serve.
#[doc(hidden)]
pub fn detect_arg_names(func: &str) -> Option<&'static [&'static str]> {
    Some(match func {
        "claim" => &[
            "logic_id",
            "technique_id",
            "procedure_id",
            "method",
            "confidence",
            "evidence",
            "visibility",
        ],
        "promote_claim" => &[
            "belief_id",
            "procedure_id",
            "method",
            "confidence",
            "evidence",
            "visibility",
            "reason",
        ],
        "disposition" => &["logic_id", "verdict", "evidence", "method", "visibility"],
        "revise_disposition" => &[
            "belief_id",
            "verdict",
            "method",
            "evidence",
            "visibility",
            "reason",
        ],
        "record_finding" => &[
            "procedure_id",
            "hunt_id",
            "platform",
            "outcome",
            "from",
            "to",
            "location",
            "log_sources",
            "not_examined",
            "inconclusive_because",
            "method",
            "confidence",
            "evidence",
            "visibility",
        ],
        "revise_finding" => &[
            "belief_id",
            "hunt_id",
            "platform",
            "outcome",
            "from",
            "to",
            "location",
            "log_sources",
            "not_examined",
            "inconclusive_because",
            "method",
            "confidence",
            "evidence",
            "visibility",
            "reason",
        ],
        "precision" => &["logic_id", "window"],
        "procedures" => &["technique", "as_of", "known_at"],
        "findings" => &["procedure", "technique", "hunt", "as_of", "known_at"],
        "threats" => &[
            "q",
            "technique",
            "kinds",
            "include_retired",
            "include_named_together",
            "limit",
        ],
        "threat" => &[
            "id",
            "include_software_techniques",
            "include_named_together",
            "as_of",
            "known_at",
        ],
        "reports" => &["q", "limit"],
        "report" | "flow" => &["source", "as_of", "known_at"],
        "coverage_gaps" | "blinded" | "recommend_sources" => &[],
        _ => return None,
    })
}

/// Decodes a playbook's call of `func` with `args`, refusing an unknown function or
/// malformed args with the message the playbook sees.
fn decode_detect_call(func: &str, args: &Value) -> Result<DetectCall, String> {
    let accepted =
        detect_arg_names(func).ok_or_else(|| format!("unknown detect function {func:?}"))?;
    check_args(func, accepted, args)?;
    Ok(match func {
        "claim" => DetectCall::Claim(claim_request(args)?),
        "promote_claim" => DetectCall::PromoteClaim(promote_claim_request(args)?),
        "disposition" => DetectCall::Disposition(disposition_request(args)?),
        "revise_disposition" => DetectCall::ReviseDisposition(revise_disposition_request(args)?),
        "record_finding" => DetectCall::RecordFinding(record_finding_request(args)?),
        "revise_finding" => DetectCall::ReviseFinding(revise_finding_request(args)?),
        "precision" => DetectCall::Precision(precision_request(args)?),
        "procedures" => DetectCall::Procedures {
            req: ProceduresRequest::new(opt_id(args, "technique")?).map_err(|e| e.to_string())?,
            as_of: opt_time(args, "as_of")?,
            known_at: opt_time(args, "known_at")?,
        },
        "findings" => DetectCall::Findings {
            by: FindingsBy::one_of(
                opt_id(args, "procedure")?,
                opt_id(args, "technique")?,
                opt_id(args, "hunt")?,
            )
            .map_err(|e| e.to_string())?,
            as_of: opt_time(args, "as_of")?,
            known_at: opt_time(args, "known_at")?,
        },
        "threats" => DetectCall::Threats(threats_request(args)?),
        "threat" => DetectCall::Threat {
            req: ThreatRequest::new(
                req_id(args, "id")?,
                opt_flag(args, "include_software_techniques")?,
                opt_flag(args, "include_named_together")?,
            )
            .map_err(|e| e.to_string())?,
            as_of: opt_time(args, "as_of")?,
            known_at: opt_time(args, "known_at")?,
        },
        "reports" => {
            let q = opt_id(args, "q")?;
            let limit = opt_count(args, "limit")?;
            let req = ReportsRequest::new(q.as_deref(), limit).map_err(|e| e.to_string())?;
            DetectCall::Reports(req)
        }
        "report" => DetectCall::Report {
            req: ReportRequest::new(req_id(args, "source")?).map_err(|e| e.to_string())?,
            as_of: opt_time(args, "as_of")?,
            known_at: opt_time(args, "known_at")?,
        },
        "flow" => DetectCall::Flow {
            req: ReportRequest::new(req_id(args, "source")?).map_err(|e| e.to_string())?,
            as_of: opt_time(args, "as_of")?,
            known_at: opt_time(args, "known_at")?,
        },
        "coverage_gaps" => DetectCall::CoverageGaps,
        "blinded" => DetectCall::Blinded,
        "recommend_sources" => DetectCall::RecommendSources,
        _ => return Err(format!("unknown detect function {func:?}")),
    })
}

/// Refuses `args` unless it is a JSON object holding only `accepted` names, so a
/// misspelt optional argument is an error rather than a silent default.
fn check_args(func: &str, accepted: &[&str], args: &Value) -> Result<(), String> {
    let obj = args.as_object().ok_or_else(|| {
        format!(
            "cyber-gecko.{func} arguments must be a JSON object, got {}",
            gecko_extension_api::shown(args)
        )
    })?;
    match obj.keys().find(|k| !accepted.contains(&k.as_str())) {
        None => Ok(()),
        Some(k) => {
            let shown = gecko_extension_api::shown(&Value::String(k.clone()));
            Err(if accepted.is_empty() {
                format!(
                    "cyber-gecko.{func} does not accept the argument {shown}; it takes no arguments"
                )
            } else {
                format!(
                    "cyber-gecko.{func} does not accept the argument {shown}; it accepts {}",
                    accepted.join(", ")
                )
            })
        }
    }
}

/// Whether the bridge accepts `args` for `func`, with the refusal a playbook would see.
#[doc(hidden)]
pub fn decode_detect_args(func: &str, args: &Value) -> Result<(), String> {
    decode_detect_call(func, args).map(|_| ())
}

/// Parses a sandbox call's JSON `args`, runs the detect function `func`, and
/// returns its report as JSON or its failure as the message a playbook sees.
async fn dispatch(
    graph: &dyn GraphSnapshots,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    access: Access,
    func: &str,
    args: Value,
) -> Result<Value, String> {
    let now = ctx.occurred_at;
    let actor = &ctx.actor;
    // A write's check and its commit are separate transactions on every surface, so
    // the writes read the store; each read answers from one snapshot, dropped when
    // its arm returns.
    match decode_detect_call(func, &args)? {
        DetectCall::Claim(req) => to_json(claim(graph, edges, ctx, req).await),
        DetectCall::PromoteClaim(req) => to_json(promote_claim(graph, edges, ctx, req).await),
        DetectCall::Disposition(req) => to_json(disposition(graph, edges, ctx, req).await),
        DetectCall::ReviseDisposition(req) => {
            to_json(revise_disposition(graph, edges, ctx, req).await)
        }
        DetectCall::RecordFinding(req) => to_json(record_finding(graph, edges, ctx, req).await),
        DetectCall::ReviseFinding(req) => to_json(revise_finding(graph, edges, ctx, req).await),
        DetectCall::CoverageGaps => {
            let snap = snapshot(graph).await?;
            to_json(coverage_gaps(snap.as_ref(), actor, now).await)
        }
        DetectCall::Blinded => {
            let snap = snapshot(graph).await?;
            to_json(blinded(snap.as_ref(), actor, now).await)
        }
        DetectCall::RecommendSources => {
            let snap = snapshot(graph).await?;
            to_json(recommend_sources(snap.as_ref(), actor, now).await)
        }
        DetectCall::Precision(req) => {
            let snap = snapshot(graph).await?;
            to_json(precision(snap.as_ref(), actor, now, req).await)
        }
        DetectCall::Procedures {
            req,
            as_of,
            known_at,
        } => {
            let point = BitemporalPoint::resolve(as_of, known_at, now);
            let snap = snapshot(graph).await?;
            to_json(procedures(snap.as_ref(), actor, &point, &req).await)
        }
        DetectCall::Findings {
            by,
            as_of,
            known_at,
        } => {
            let point = BitemporalPoint::resolve(as_of, known_at, now);
            let snap = snapshot(graph).await?;
            to_json(findings(snap.as_ref(), actor, &point, by).await)
        }
        DetectCall::Threats(req) => {
            let snap = snapshot(graph).await?;
            to_json(threats(snap.as_ref(), access, &req).await)
        }
        DetectCall::Threat {
            req,
            as_of,
            known_at,
        } => {
            let point = BitemporalPoint::resolve(as_of, known_at, now);
            let snap = snapshot(graph).await?;
            to_json(threat(snap.as_ref(), access, actor, &point, &req).await)
        }
        DetectCall::Reports(req) => {
            let snap = snapshot(graph).await?;
            to_json(reports(snap.as_ref(), access, &req).await)
        }
        DetectCall::Report {
            req,
            as_of,
            known_at,
        } => {
            let point = BitemporalPoint::resolve(as_of, known_at, now);
            let snap = snapshot(graph).await?;
            to_json(report(snap.as_ref(), access, actor, &point, &req).await)
        }
        DetectCall::Flow {
            req,
            as_of,
            known_at,
        } => {
            let point = BitemporalPoint::resolve(as_of, known_at, now);
            let snap = snapshot(graph).await?;
            to_json(flow(snap.as_ref(), access, actor, &point, &req).await)
        }
    }
}

/// One snapshot of `graph`, or its failure as the message a playbook sees for a
/// failed read.
async fn snapshot(graph: &dyn GraphSnapshots) -> Result<Box<dyn GraphReader + '_>, String> {
    graph
        .snapshot()
        .await
        .map_err(|e| DetectError::from(e).to_string())
}

/// A report as the JSON a playbook reads, or its failure's message.
fn to_json<T: serde::Serialize>(result: Result<T, DetectError>) -> Result<Value, String> {
    let report = result.map_err(|e| e.to_string())?;
    serde_json::to_value(report).map_err(|e| format!("serializing a detect report: {e}"))
}

/// `claim`'s sandbox arguments.
fn claim_request(args: &Value) -> Result<ClaimRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    let technique_id = req_id(args, "technique_id")?;
    let procedure_id = opt_id(args, "procedure_id")?;
    let method = opt_method(args)?;
    let confidence = req_f64(args, "confidence")?;
    // The confidence is judged before the evidence is read, as the arguments are
    // documented; `ClaimRequest::new` applies the same rule again.
    request::checked_confidence(confidence, method).map_err(|e| e.to_string())?;
    ClaimRequest::new(
        logic_id,
        technique_id,
        procedure_id,
        method,
        confidence,
        mem_ids(args, "evidence")?,
        opt_visibility(args)?,
    )
    .map_err(|e| e.to_string())
}

/// `promote_claim`'s sandbox arguments; `reason` is required, and an absent `visibility`
/// keeps the replaced claim's.
fn promote_claim_request(args: &Value) -> Result<PromoteClaimRequest, String> {
    let belief_id = req_id(args, "belief_id")?;
    let reason = req_str(args, "reason")?;
    let method = opt_method(args)?;
    let confidence = req_f64(args, "confidence")?;
    // The confidence is judged before the evidence is read, as in `claim_request`.
    request::checked_confidence(confidence, method).map_err(|e| e.to_string())?;
    PromoteClaimRequest::new(
        belief_id,
        opt_id(args, "procedure_id")?,
        method,
        confidence,
        mem_ids(args, "evidence")?,
        opt_visibility_inherit(args)?,
        reason,
    )
    .map_err(|e| e.to_string())
}

/// `disposition`'s sandbox arguments.
fn disposition_request(args: &Value) -> Result<DispositionRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    let verdict = verdict_arg(args)?;
    // Alert references, if supplied, back the disposition belief.
    DispositionRequest::new(
        logic_id,
        verdict,
        opt_method(args)?,
        mem_ids(args, "evidence")?,
        opt_visibility(args)?,
    )
    .map_err(|e| e.to_string())
}

/// `revise_disposition`'s sandbox arguments; `belief_id`, `reason` and `verdict` are
/// required, and an absent `visibility` keeps the replaced verdict's.
fn revise_disposition_request(args: &Value) -> Result<ReviseDispositionRequest, String> {
    let belief_id = req_id(args, "belief_id")?;
    let reason = req_str(args, "reason")?;
    let verdict = verdict_arg(args)?;
    ReviseDispositionRequest::new(
        belief_id,
        verdict,
        opt_method(args)?,
        mem_ids(args, "evidence")?,
        opt_visibility_inherit(args)?,
        reason,
    )
    .map_err(|e| e.to_string())
}

/// `record_finding`'s sandbox arguments.
fn record_finding_request(args: &Value) -> Result<RecordFindingRequest, String> {
    RecordFindingRequest::new(
        req_id(args, "procedure_id")?,
        opt_id(args, "hunt_id")?,
        finding_fields(args)?,
        derived(args)?,
        opt_visibility(args)?,
    )
    .map_err(|e| e.to_string())
}

/// `revise_finding`'s sandbox arguments; an absent `visibility` keeps the replaced finding's.
fn revise_finding_request(args: &Value) -> Result<ReviseFindingRequest, String> {
    ReviseFindingRequest::new(
        req_id(args, "belief_id")?,
        opt_id(args, "hunt_id")?,
        finding_fields(args)?,
        derived(args)?,
        opt_visibility_inherit(args)?,
        req_str(args, "reason")?,
    )
    .map_err(|e| e.to_string())
}

/// The arguments that say what a search found and where it looked.
fn finding_fields(args: &Value) -> Result<FindingFields, String> {
    Ok(FindingFields {
        platform: req_str(args, "platform")?,
        outcome: outcome_arg(args)?,
        from: req_str(args, "from")?,
        to: req_str(args, "to")?,
        location: req_str(args, "location")?,
        log_sources: req_strings(args, "log_sources")?,
        not_examined: opt_id(args, "not_examined")?,
        inconclusive_because: opt_id(args, "inconclusive_because")?,
    })
}

/// The arguments that say how a belief came about.
fn derived(args: &Value) -> Result<Derived, String> {
    Ok(Derived {
        method: opt_method(args)?,
        confidence: req_f64(args, "confidence")?,
        evidence: mem_ids(args, "evidence")?,
    })
}

/// The required `outcome` argument, refused unless it names an outcome.
fn outcome_arg(args: &Value) -> Result<FindingOutcome, String> {
    let raw = req_str(args, "outcome")?;
    FindingOutcome::from_str(&raw).ok_or_else(|| {
        let names: Vec<&str> = FindingOutcome::ALL.iter().map(|o| o.as_str()).collect();
        format!("unknown outcome {raw:?}; expected one of {names:?}")
    })
}

/// The required `verdict` argument, refused unless it names a verdict.
fn verdict_arg(args: &Value) -> Result<DetectionVerdict, String> {
    let raw_verdict = req_str(args, "verdict")?;
    DetectionVerdict::from_str(&raw_verdict).ok_or_else(|| {
        let names: Vec<&str> = DetectionVerdict::ALL.iter().map(|v| v.as_str()).collect();
        format!("unknown verdict {raw_verdict:?}; expected one of {names:?}")
    })
}

/// The optional `method` argument: absent or `null` is `None`; anything but a known
/// method's name is refused.
fn opt_method(args: &Value) -> Result<Option<Method>, String> {
    let Some(value) = args.get("method").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .and_then(Method::from_str)
        .map(Some)
        .ok_or_else(|| {
            let names: Vec<&str> = Method::ALL.iter().map(|m| m.as_str()).collect();
            format!(
                "argument 'method' must be one of {names:?}, got {}",
                gecko_extension_api::shown(value)
            )
        })
}

/// The optional `visibility` argument: absent or `null` is private; anything but a
/// visibility's name is refused.
fn opt_visibility(args: &Value) -> Result<Audience, String> {
    let Some(value) = args.get("visibility").filter(|v| !v.is_null()) else {
        return Ok(Audience::Private);
    };
    value.as_str().and_then(Audience::from_str).ok_or_else(|| {
        let names: Vec<&str> = Audience::ALL.iter().map(|v| v.as_str()).collect();
        format!(
            "argument 'visibility' must be one of {names:?}, got {}",
            gecko_extension_api::shown(value)
        )
    })
}

/// The optional `visibility` argument of a revision: absent or `null` is `None`,
/// which keeps the replaced belief's visibility; anything but a visibility's name is
/// refused.
fn opt_visibility_inherit(args: &Value) -> Result<Option<Audience>, String> {
    match args.get("visibility").filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(_) => opt_visibility(args).map(Some),
    }
}

/// `precision`'s sandbox arguments; `logic_id` is checked before `window`.
fn precision_request(args: &Value) -> Result<PrecisionRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    PrecisionRequest::new(logic_id, window_arg(args)?).map_err(|e| e.to_string())
}

/// The method a belief of `ctx`'s run is drafted with. A human names it, or takes
/// `default`. The host decides an agent's from its evidence, so one it names is refused.
fn drafted_method(
    ctx: &RunContext,
    named: Option<Method>,
    default: Option<Method>,
) -> Result<Option<Method>, DetectError> {
    if ctx.class == ActorClass::Human {
        return match named.or(default) {
            None => Err(DetectError::invalid(
                "method",
                "method is required: say how the claim came about",
            )),
            method => Ok(method),
        };
    }
    match named {
        Some(_) => Err(DetectError::invalid(
            "method",
            "an agent's run names no method: its evidence decides how the belief came about",
        )),
        None => Ok(None),
    }
}

/// The belief and `technique-detection` edge that claim that the detection `logic_id`
/// detects `technique_id`, its text naming the procedure `procedure_id` when there is one.
/// The belief plays detection-claim, and the logic and the technique are matched by key.
fn claim_belief(
    logic_id: &str,
    technique_id: &str,
    procedure_id: Option<&str>,
    method: Option<Method>,
    confidence: f64,
    evidence: Vec<MemId>,
    visibility: Option<Audience>,
) -> (Draft, BeliefEdge) {
    let through = procedure_id
        .map(|id| format!(" through procedure '{id}'"))
        .unwrap_or_default();
    let belief = Draft {
        text: format!(
            "detection '{logic_id}' detects technique '{technique_id}'{through} \
             (confidence {confidence})"
        ),
        method,
        confidence: Some(confidence),
        evidence,
        visibility,
        ..Draft::default()
    };
    let edge = BeliefEdge {
        relation: "technique-detection".into(),
        players: vec![
            ("detecting-logic".into(), GraphValue::from(logic_id)),
            ("detected-technique".into(), GraphValue::from(technique_id)),
        ],
        attrs: vec![],
    };
    (belief, edge)
}

/// The request that ends `belief_id` with the successor `belief`, which carries the edges
/// `written`, and takes over the visible assumptions and the window. `same_claim` says that the successor restates the claim, so that what
/// depended on the old belief depends on it.
fn revision(
    belief_id: &str,
    belief: Draft,
    written: Vec<BeliefEdge>,
    same_claim: bool,
    reason: String,
) -> EdgedEnd {
    EdgedEnd {
        end: EndRequest {
            id: MemId::new(belief_id),
            successor: Some(belief),
            effective_at: None,
            same_claim,
            reason: Some(reason),
            max_tier: None,
        },
        written,
        dropped: vec![],
        keep_others: false,
        keep_assumptions: true,
    }
}

/// The successor that `ended` names; an ending that was asked for one always does.
fn successor_of(ended: &Ended) -> Result<String, DetectError> {
    ended
        .successor
        .as_ref()
        .map(MemId::to_string)
        .ok_or_else(|| {
            DetectError::Internal(format!("the ending `{}` names no successor", ended.edge))
        })
}

/// Asserts "logic detects technique" as a belief committed with its
/// `technique-detection` edge, and with a `claim-procedure` edge when the request names the
/// procedure it detects the technique through. Refuses (never fabricates) when the logic or
/// the technique is absent from the graph, or the technique is retired, and then a procedure
/// that a claim on the technique may not name.
pub async fn claim(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: ClaimRequest,
) -> Result<ClaimReply, DetectError> {
    let ClaimRequest {
        logic_id,
        technique_id,
        procedure_id,
        method,
        confidence,
        evidence,
        visibility,
    } = req;
    let method = drafted_method(ctx, method, None)?;
    ensure_logic_and_technique(graph, &logic_id, &technique_id).await?;
    let procedure = match &procedure_id {
        Some(id) => Some(claim_procedure::claimable(graph, id, &technique_id).await?),
        None => None,
    };

    let (belief, edge) = claim_belief(
        &logic_id,
        &technique_id,
        procedure_id.as_deref(),
        method,
        confidence,
        evidence,
        Some(visibility),
    );
    let mut written = vec![edge];
    written.extend(procedure.as_ref().map(Claimable::edge));
    let belief_id = edges.assert_with_edges(ctx, belief, &written).await?;
    Ok(ClaimReply {
        belief_id: belief_id.0,
        logic_id,
        technique_id,
        procedure: procedure.as_ref().map(Claimable::shown),
    })
}

/// Revises the detection claim `belief_id` that the caller may see: ends it with
/// a successor on the claim's own logic and technique, at the request's method,
/// confidence and visibility. The successor keeps the claim's visible assumptions and
/// restates the same claim, so ending it reports what depends on the claim.
///
/// The successor names the procedure the claim named, with the definition hash it kept,
/// whatever became of the procedure. A request that names that procedure says that the claim
/// was checked against the present definition, and takes its hash. One that names a procedure
/// for a claim without one narrows the claim: it is then not the same claim, and the reply
/// says what rested on the old one.
///
/// Refuses when the belief is absent, hidden from the caller, or not a claim; when its
/// technique is no longer live, since a retired one is never swapped for another with its id;
/// when the request names another procedure than the claim's, or one that a new claim could
/// not name; and then, by the ledger, when it has an ending in force, also one still to come.
pub async fn promote_claim(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: PromoteClaimRequest,
) -> Result<PromoteClaimReply, DetectError> {
    let PromoteClaimRequest {
        belief_id,
        procedure_id,
        method,
        confidence,
        evidence,
        visibility,
        reason,
    } = req;
    let method = drafted_method(ctx, method, None)?;
    let (key, facts, current) = claim_edge(graph, &ctx.actor, &belief_id).await?;
    let technique_id = match (facts.live, facts.technique) {
        (true, Some(attack_id)) => attack_id,
        _ => {
            let shown = facts
                .retired
                .unwrap_or_else(|| key.technique_concept_id.clone());
            let start: BTreeSet<String> = [key.technique_concept_id].into();
            let replacements: BTreeSet<String> = live_replacements(graph, &start, "attack-pattern")
                .await?
                .into_values()
                .collect();
            let why = if replacements.is_empty() {
                format!("technique '{shown}' is no longer live")
            } else {
                retired_technique_message(
                    &shown,
                    &replacements,
                    "claim a live replacement and end this claim, unless it already has an ending",
                )
            };
            return Err(DetectError::RetiredTechnique {
                message: format!("cannot promote claim '{belief_id}': {why}"),
                technique_id: shown,
            });
        }
    };
    let logic_id = key.concept_id;
    let same_claim = procedure_id.is_none() || current.is_some();
    let (named, procedure) = match procedure_id {
        None => (None, current),
        Some(id) => {
            if let Some(current) = current.filter(|c| c.concept_id != id) {
                return Err(claim_procedure::swap_refusal(&belief_id, &current));
            }
            let checked = claim_procedure::claimable(graph, &id, &technique_id).await?;
            (Some(checked.edge()), Some(checked.shown()))
        }
    };

    let (belief, edge) = claim_belief(
        &logic_id,
        &technique_id,
        procedure.as_ref().map(|p| p.concept_id.as_str()),
        method,
        confidence,
        evidence,
        visibility,
    );
    let mut written = vec![edge];
    written.extend(named);
    // Without one written, the ledger copies the old claim's `claim-procedure` with its hash.
    let end = EdgedEnd {
        keep_others: true,
        ..revision(&belief_id, belief, written, same_claim, reason)
    };
    let ended = edges.end_with_edges(ctx, end).await?;
    Ok(PromoteClaimReply {
        belief_id: successor_of(&ended)?,
        replaced: belief_id,
        edge_id: ended.edge.0,
        logic_id,
        technique_id,
        procedure,
        undermined: ended.undermined.into(),
    })
}

/// The belief and `alert-disposition` edge that record `verdict` on the detection
/// `logic_id`; the belief plays disposition-belief and the logic is matched by key.
fn disposition_belief(
    logic_id: &str,
    verdict: DetectionVerdict,
    method: Option<Method>,
    evidence: Vec<MemId>,
    visibility: Option<Audience>,
) -> (Draft, BeliefEdge) {
    let belief = Draft {
        text: format!(
            "disposition of detection '{logic_id}': {}",
            verdict.as_str()
        ),
        method,
        evidence,
        visibility,
        ..Draft::default()
    };
    let edge = BeliefEdge {
        relation: "alert-disposition".into(),
        players: vec![("dispositioned-logic".into(), GraphValue::from(logic_id))],
        attrs: vec![(
            "detection-verdict".into(),
            GraphValue::from(verdict.as_str()),
        )],
    };
    (belief, edge)
}

/// How a verdict came about when a human's run does not say.
const VERDICT_METHOD: Option<Method> = Some(Method::HumanAssertion);

/// Records a verdict on a detection as a belief committed with its
/// `alert-disposition` edge carrying the verdict. Refuses when the logic is absent.
pub async fn disposition(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: DispositionRequest,
) -> Result<DispositionReply, DetectError> {
    let DispositionRequest {
        logic_id,
        verdict,
        method,
        evidence,
        visibility,
    } = req;
    let method = drafted_method(ctx, method, VERDICT_METHOD)?;
    ensure_concept(graph, &logic_id).await?;
    let (belief, edge) = disposition_belief(&logic_id, verdict, method, evidence, Some(visibility));
    let belief_id = edges.assert_with_edges(ctx, belief, &[edge]).await?;
    Ok(DispositionReply {
        belief_id: belief_id.0,
        logic_id,
        verdict,
    })
}

/// Revises the verdict `belief_id` that the caller may see: ends it with a
/// successor on the verdict's own logic, which also rests on each assumption of the old
/// verdict that the caller may see. Refuses when the belief is absent, hidden from the
/// caller, or not a verdict, and, by the ledger, when it has an ending in force, also one
/// still to come. A revision to the same verdict is allowed.
pub async fn revise_disposition(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: ReviseDispositionRequest,
) -> Result<ReviseDispositionReply, DetectError> {
    let ReviseDispositionRequest {
        belief_id,
        verdict,
        method,
        evidence,
        visibility,
        reason,
    } = req;
    let method = drafted_method(ctx, method, VERDICT_METHOD)?;
    let logic_id = disposition_logic(graph, &ctx.actor, &belief_id).await?;
    ensure_concept(graph, &logic_id).await?;

    let (belief, edge) = disposition_belief(&logic_id, verdict, method, evidence, visibility);
    let ended = edges
        .end_with_edges(ctx, revision(&belief_id, belief, vec![edge], false, reason))
        .await?;
    Ok(ReviseDispositionReply {
        belief_id: successor_of(&ended)?,
        replaced: belief_id,
        edge_id: ended.edge.0,
        logic_id,
        verdict,
    })
}

/// Live techniques with no detection claim holding now that `actor` may see, each
/// with the ATT&CK ids of its live tactics. A technique with live sub-techniques also carries how many of
/// them have a claim holding now. `by_tactic` gives each live tactic's count of live
/// techniques, how many of them are gaps, and those gaps.
pub async fn coverage_gaps(
    graph: &dyn GraphReader,
    actor: &ActorId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<CoverageGaps, DetectError> {
    let rows = read(
        graph,
        &format!(
            "match $t isa attack-pattern; {} \
             fetch {{ \"concept_id\": $t.concept-id, \"attack_id\": $t.attack-id }};",
            live("t")
        ),
        &[],
        &[],
    )
    .await?;
    let claimed: BTreeSet<String> =
        claims::point_claims(graph, actor, &BitemporalPoint::Present { now })
            .await?
            .into_iter()
            .map(|c| c.technique)
            .collect();

    // Gap technique concept id -> its ATT&CK id. A live sub-technique is claimed
    // exactly when it is not in the gap list, which applies the same liveness.
    let mut gap_ids: BTreeMap<String, Option<String>> = BTreeMap::new();
    for row in &rows {
        let concept_id = field(row, "concept_id")?;
        if !claimed.contains(&concept_id) {
            gap_ids.insert(concept_id, opt_str(row, "attack_id"));
        }
    }
    let sub_rows = read(
        graph,
        &format!(
            "match subtechnique-of (subtechnique: $s, parent: $p); {} \
             fetch {{ \"parent\": $p.concept-id, \"sub\": $s.concept-id }};",
            live("s")
        ),
        &[],
        &[],
    )
    .await?;
    // parent concept id -> (claimed, total)
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for row in &sub_rows {
        let entry = counts.entry(field(row, "parent")?).or_default();
        entry.1 += 1;
        if !gap_ids.contains_key(&field(row, "sub")?) {
            entry.0 += 1;
        }
    }
    let pairs = read(
        graph,
        &format!(
            "match technique-tactic (technique: $t, tactic: $tac); {} {} \
             fetch {{ \"tech_cid\": $t.concept-id, \"tac_cid\": $tac.concept-id, \
                      \"tac_aid\": $tac.attack-id, \"shortname\": $tac.tactic-shortname, \
                      \"name\": $tac.title }};",
            live("t"),
            live("tac")
        ),
        &[],
        &[],
    )
    .await?;
    let (mut tactics, by_tactic) =
        group_by_tactic(&pairs, &gap_ids).map_err(DetectError::Malformed)?;
    let mut undetected: Vec<UndetectedTechnique> = gap_ids
        .into_iter()
        .map(|(concept_id, attack_id)| UndetectedTechnique {
            sub_techniques: counts
                .get(&concept_id)
                .map(|&(claimed, total)| SubTechniqueCount { claimed, total }),
            tactics: tactics.remove(&concept_id).unwrap_or_default(),
            concept_id,
            attack_id,
        })
        .collect();
    sort_gap_rows(&mut undetected);
    Ok(CoverageGaps {
        undetected_techniques: undetected,
        by_tactic,
    })
}

/// Orders gap rows by ATT&CK id, then the rows without one by concept id.
fn sort_gap_rows(rows: &mut [UndetectedTechnique]) {
    rows.sort_by(|a, b| {
        (a.attack_id.is_none(), &a.attack_id, &a.concept_id).cmp(&(
            b.attack_id.is_none(),
            &b.attack_id,
            &b.concept_id,
        ))
    });
}

/// Each gap technique's sorted tactic ATT&CK ids, by concept id, and the
/// `by_tactic` entries.
type TacticGrouping = (BTreeMap<String, Vec<String>>, Vec<TacticCoverage>);

/// Groups live `technique-tactic` rows by tactic. `gaps` maps each gap technique's
/// concept id to its ATT&CK id, if it has one. Returns each gap technique's sorted
/// tactic ATT&CK ids, by concept id, and one entry per tactic, sorted by ATT&CK id:
/// its live technique count, its gap count, and its gaps by ATT&CK id (or concept id
/// for a technique without one). A tactic with no ATT&CK id is an error naming it.
fn group_by_tactic(
    pairs: &[Value],
    gaps: &BTreeMap<String, Option<String>>,
) -> Result<TacticGrouping, String> {
    struct Tactic {
        concept_id: String,
        shortname: Option<String>,
        name: Option<String>,
        live: BTreeSet<String>,
        gaps: BTreeSet<String>,
    }
    let mut by_tactic: BTreeMap<String, Tactic> = BTreeMap::new();
    let mut tactics: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in pairs {
        let tech = row_str(row, "tech_cid")?;
        let tac_cid = row_str(row, "tac_cid")?;
        let Some(tac_aid) = row.get("tac_aid").and_then(Value::as_str) else {
            return Err(format!(
                "tactic '{tac_cid}' has no ATT&CK id, so coverage cannot be grouped by it"
            ));
        };
        let entry = by_tactic
            .entry(tac_aid.to_string())
            .or_insert_with(|| Tactic {
                concept_id: tac_cid,
                shortname: opt_str(row, "shortname"),
                name: opt_str(row, "name"),
                live: BTreeSet::new(),
                gaps: BTreeSet::new(),
            });
        entry.live.insert(tech.clone());
        if let Some(gap_aid) = gaps.get(&tech) {
            entry
                .gaps
                .insert(gap_aid.clone().unwrap_or_else(|| tech.clone()));
            tactics.entry(tech).or_default().insert(tac_aid.to_string());
        }
    }
    let by_tactic = by_tactic
        .into_iter()
        .map(|(attack_id, t)| TacticCoverage {
            attack_id,
            concept_id: t.concept_id,
            shortname: t.shortname,
            name: t.name,
            live: t.live.len() as u64,
            undetected: t.gaps.len() as u64,
            techniques: t.gaps.into_iter().collect(),
        })
        .collect();
    let tactics = tactics
        .into_iter()
        .map(|(tech, ids)| (tech, ids.into_iter().collect()))
        .collect();
    Ok((tactics, by_tactic))
}

/// Whether a belief of `tier` was verified by a human.
pub(crate) fn is_human_verified(tier: Tier) -> bool {
    tier == Tier::UserStated
}

/// The `method` of a fetched row; a missing or unknown method is malformed.
pub(crate) fn method(row: &Value) -> Result<Method, DetectError> {
    let m = field(row, "method")?;
    Method::from_str(&m)
        .ok_or_else(|| DetectError::Malformed(format!("an unknown method `{m}`: {row}")))
}

/// The `verdict` of a fetched row; a missing or unknown verdict is malformed.
pub(crate) fn parse_verdict(row: &Value) -> Result<DetectionVerdict, DetectError> {
    let v = field(row, "verdict")?;
    DetectionVerdict::from_str(&v)
        .ok_or_else(|| DetectError::Malformed(format!("an unknown verdict `{v}`: {row}")))
}

/// The pattern that skips `$var` when it has `retired-at`, `revoked true` or
/// `deprecated true`. `var` is a variable name from this module, never a value.
pub(crate) fn live(var: &str) -> String {
    format!(
        "not {{ ${var} has revoked true; }}; \
         not {{ ${var} has deprecated true; }}; \
         not {{ ${var} has retired-at ${var}_retired; }};"
    )
}

fn row_str(row: &Value, field: &str) -> Result<String, String> {
    row.get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("a graph row has no string `{field}`: {row}"))
}

/// `row`'s string `field`, or a malformed-row error naming it.
pub(crate) fn field(row: &Value, name: &str) -> Result<String, DetectError> {
    row_str(row, name).map_err(DetectError::Malformed)
}

/// `row`'s string `field`, or `None` when it is absent or not a string.
pub(crate) fn opt_str(row: &Value, name: &str) -> Option<String> {
    row.get(name).and_then(Value::as_str).map(str::to_string)
}

/// Runs `query` with the string parameters `names` bound to `values`.
pub(crate) async fn read(
    graph: &dyn GraphReader,
    query: &str,
    names: &[&str],
    values: &[&str],
) -> Result<Vec<Value>, DetectError> {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let values: Vec<GraphValue> = values.iter().map(|v| GraphValue::from(*v)).collect();
    Ok(graph.read(query, &names, &values).await?)
}

/// Runs `futures` concurrently, preserving their order in the output and failing on the first
/// error. Polls in index order so synchronous readers observe deterministic order.
pub(crate) async fn try_join_all<F, T, E>(futures: Vec<F>) -> Result<Vec<T>, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    enum State<F, T> {
        Pending(std::pin::Pin<Box<F>>),
        Done(T),
        Taken,
    }
    let mut states: Vec<State<F, T>> = futures
        .into_iter()
        .map(|f| State::Pending(Box::pin(f)))
        .collect();
    std::future::poll_fn(|cx| {
        let mut all_done = true;
        for state in &mut states {
            if let State::Pending(fut) = state {
                match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(Ok(val)) => *state = State::Done(val),
                    std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                    std::task::Poll::Pending => all_done = false,
                }
            }
        }
        if !all_done {
            return std::task::Poll::Pending;
        }
        let mut out = Vec::with_capacity(states.len());
        for state in &mut states {
            if let State::Done(val) = std::mem::replace(state, State::Taken) {
                out.push(val);
            }
        }
        std::task::Poll::Ready(Ok(out))
    })
    .await
}

/// Runs `query` once over every row of `rows`, binding the string parameters
/// `names` to each row's values.
pub(crate) async fn read_rows(
    graph: &dyn GraphReader,
    query: &str,
    names: &[&str],
    rows: &[Vec<&str>],
) -> Result<Vec<Value>, DetectError> {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let rows: Vec<Vec<GraphValue>> = rows
        .iter()
        .map(|row| row.iter().map(|v| GraphValue::from(*v)).collect())
        .collect();
    Ok(graph.read_rows(query, &names, &rows).await?)
}

/// One claim the report covers: its detecting logic and its technique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ClaimKey {
    concept_id: String,
    technique_concept_id: String,
}

/// What a report needs of a claimed technique: its attack-id, if it still has one,
/// its retired attack-id, if it is retired, and whether it is live.
#[derive(Debug, Default)]
struct ClaimFacts {
    technique: Option<String>,
    retired: Option<String>,
    live: bool,
}

/// A (technique concept id, platform) pair.
type Pair = (String, String);

/// A claim row's technique facts: its attack-id and retired attack-id, if any, and
/// whether it is live (not revoked, deprecated or retired).
fn claim_facts(row: &Value) -> ClaimFacts {
    let flag = |name: &str| row.get(name).and_then(Value::as_bool) == Some(true);
    let retired_at = row.get("retired_at").is_some_and(|v| !v.is_null());
    ClaimFacts {
        technique: opt_str(row, "technique"),
        retired: opt_str(row, "retired"),
        live: !flag("revoked") && !flag("deprecated") && !retired_at,
    }
}

/// The `technique-detection` edge of the claim `belief_id` that `actor` may see, whether or
/// not it has an ending, which is the ledger's to refuse: its logic and technique, the
/// technique's facts, and the procedure the claim names. No edge is `NotFound`; more than one is `Malformed`, since `claim` writes exactly one.
async fn claim_edge(
    graph: &dyn GraphReader,
    actor: &ActorId,
    belief_id: &str,
) -> Result<(ClaimKey, ClaimFacts, Option<ClaimProcedure>), DetectError> {
    let rows = graph
        .read(
            &format!(
                "given $bid: string, $actor: string; \
                 match $b isa belief, has concept-id $bc; $bc == $bid; \
                       technique-detection (detecting-logic: $d, detected-technique: $t, \
                                            detection-claim: $b); \
                       {} \
                 fetch {{ \"concept_id\": $d.concept-id, \"technique_concept_id\": $t.concept-id, \
                         \"technique\": $t.attack-id, \"retired\": $t.retired-attack-id, \
                         \"revoked\": $t.revoked, \"deprecated\": $t.deprecated, \
                         \"retired_at\": $t.retired-at, {PROCEDURE_FETCH} }};",
                visible_to_actor("$b", "c", "actor")
            ),
            &["bid".into(), "actor".into()],
            &[
                GraphValue::from(belief_id),
                GraphValue::from(actor.0.as_str()),
            ],
        )
        .await?;
    let row = one_edge_row(
        &rows,
        "claim",
        belief_id,
        "technique-detection",
        "no detection claim '{belief_id}': the belief is absent, not visible to \
         this actor, or not a detection claim",
    )?;
    let key = ClaimKey {
        concept_id: field(row, "concept_id")?,
        technique_concept_id: field(row, "technique_concept_id")?,
    };
    Ok((
        key,
        claim_facts(row),
        claim_procedure::claim_procedure(row)?,
    ))
}

/// The one row of an edge read for the belief `belief_id`. No row is `NotFound` on
/// `resource` with `absent` as its message (`{belief_id}` is filled in); more than
/// one is `Malformed`, since the writer commits exactly one `relation` edge.
fn one_edge_row<'a>(
    rows: &'a [Value],
    resource: &str,
    belief_id: &str,
    relation: &str,
    absent: &str,
) -> Result<&'a Value, DetectError> {
    match rows {
        [row] => Ok(row),
        [] => Err(DetectError::NotFound {
            resource: resource.into(),
            id: belief_id.to_string(),
            message: absent.replace("{belief_id}", belief_id),
        }),
        many => Err(DetectError::Malformed(format!(
            "{resource} '{belief_id}' has {} {relation} edges; a {resource} has exactly one",
            many.len()
        ))),
    }
}

/// The detecting logic of the verdict `belief_id` that `actor` may see, whether or not it
/// has an ending, which is the ledger's to refuse, from its `alert-disposition` edge. The edge's verdict must be a known one.
async fn disposition_logic(
    graph: &dyn GraphReader,
    actor: &ActorId,
    belief_id: &str,
) -> Result<String, DetectError> {
    let rows = graph
        .read(
            &format!(
                "given $bid: string, $actor: string; \
                 match $b isa belief, has concept-id $bc; $bc == $bid; \
                       $d isa alert-disposition, \
                         links (dispositioned-logic: $l, disposition-belief: $b), \
                         has detection-verdict $v; \
                       {} \
                 fetch {{ \"concept_id\": $l.concept-id, \"verdict\": $v }};",
                visible_to_actor("$b", "c", "actor")
            ),
            &["bid".into(), "actor".into()],
            &[
                GraphValue::from(belief_id),
                GraphValue::from(actor.0.as_str()),
            ],
        )
        .await?;
    let row = one_edge_row(
        &rows,
        "disposition",
        belief_id,
        "alert-disposition",
        "no disposition '{belief_id}': the belief is absent, not visible to this \
         actor, or not a disposition",
    )?;
    let verdict = field(row, "verdict")?;
    if DetectionVerdict::from_str(&verdict).is_none() {
        return Err(DetectError::Malformed(format!(
            "disposition '{belief_id}' carries the unknown verdict '{verdict}'"
        )));
    }
    field(row, "concept_id")
}

/// The visible claims holding now, the declared platforms, and the telemetry of
/// every live claimed technique on each declared platform.
struct Assessment {
    claims: BTreeMap<ClaimKey, ClaimFacts>,
    platforms: BTreeSet<String>,
    telemetry: BTreeMap<Pair, PairTelemetry>,
}

impl Assessment {
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Assessment, DetectError> {
        let claims: BTreeMap<ClaimKey, ClaimFacts> =
            claims::point_claims(graph, actor, &BitemporalPoint::Present { now })
                .await?
                .into_iter()
                .map(|c| {
                    let key = ClaimKey {
                        concept_id: c.cell.logic_id,
                        technique_concept_id: c.technique,
                    };
                    let facts = ClaimFacts {
                        technique: c.attack_id,
                        retired: c.retired_attack_id,
                        live: c.live,
                    };
                    (key, facts)
                })
                .collect();
        let platforms = telemetry::declared_platforms(graph).await?;
        let pairs: BTreeSet<Pair> = claims
            .iter()
            .filter(|(_, facts)| facts.live)
            .flat_map(|(key, _)| {
                platforms
                    .iter()
                    .map(|p| (key.technique_concept_id.clone(), p.clone()))
            })
            .collect();
        let telemetry = telemetry::telemetry(graph, &pairs, &platforms).await?;
        Ok(Assessment {
            claims,
            platforms,
            telemetry,
        })
    }

    /// The claim's status on `platform`: unassessed for a technique that is not live.
    fn status(&self, key: &ClaimKey, platform: &str) -> PlatformStatus {
        self.pair(key, platform)
            .map_or(PlatformStatus::Unassessed, |t| t.status)
    }

    /// The listed analytics of the claim's technique on `platform`.
    fn analytics(&self, key: &ClaimKey, platform: &str) -> &[AnalyticCheck] {
        self.pair(key, platform)
            .map_or(&[][..], |t| t.analytics.as_slice())
    }

    fn pair(&self, key: &ClaimKey, platform: &str) -> Option<&PairTelemetry> {
        if !self.claims.get(key).is_some_and(|facts| facts.live) {
            return None;
        }
        self.telemetry
            .get(&(key.technique_concept_id.clone(), platform.to_string()))
    }
}

/// Every visible claim holding at `now`, on every declared platform, with its
/// status (`covered`, `blind` or `unassessed`), as (logic, technique concept id,
/// platform, status). The persisted `claim-platforms` function's rule, for tests
/// that compare the two.
#[doc(hidden)]
pub async fn claim_platform_statuses(
    graph: &dyn GraphReader,
    actor: &ActorId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<BTreeSet<(String, String, String, &'static str)>, DetectError> {
    let a = Assessment::read(graph, actor, now).await?;
    Ok(a.claims
        .keys()
        .flat_map(|key| {
            a.platforms.iter().map(|p| {
                let status = match a.status(key, p) {
                    PlatformStatus::Covered => "covered",
                    PlatformStatus::Blind => "blind",
                    PlatformStatus::Unassessed => "unassessed",
                };
                (
                    key.concept_id.clone(),
                    key.technique_concept_id.clone(),
                    p.clone(),
                    status,
                )
            })
        })
        .collect())
}

/// For each detection claim holding now that `actor` may see, with a declared
/// platform it is blind on or cannot assess: the blind platforms with what each
/// lacks, and the unassessed platforms. Errors on a graph it cannot judge: one with
/// no sensor file, or with no current ATT&CK detection data.
pub async fn blinded(
    graph: &dyn GraphReader,
    actor: &ActorId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Blinded, DetectError> {
    require_judgeable(graph).await?;
    let a = Assessment::read(graph, actor, now).await?;
    let retired: BTreeSet<String> = a
        .claims
        .iter()
        .filter(|(_, facts)| facts.retired.is_some())
        .map(|(key, _)| key.technique_concept_id.clone())
        .collect();
    let replacements = if retired.is_empty() {
        BTreeMap::new()
    } else {
        live_replacements(graph, &retired, "cyber-object").await?
    };

    let mut detections = Vec::new();
    for (key, facts) in &a.claims {
        let mut blind_platforms = Vec::new();
        let mut unassessed = Vec::new();
        for platform in &a.platforms {
            match a.status(key, platform) {
                // A platform with an analytic that can run is not blind, whatever
                // another analytic there lacks.
                PlatformStatus::Covered => {}
                PlatformStatus::Blind => {
                    blind_platforms.extend(blind_analytics(platform, a.analytics(key, platform))?)
                }
                PlatformStatus::Unassessed => unassessed.push(platform.clone()),
            }
        }
        if blind_platforms.is_empty() && unassessed.is_empty() {
            continue;
        }
        detections.push(BlindedDetection {
            concept_id: key.concept_id.clone(),
            technique: facts.technique.clone(),
            technique_concept_id: key.technique_concept_id.clone(),
            blind_platforms,
            unassessed_platforms: unassessed,
            // Only a retired technique's row names its retired id and replacement.
            retired: facts.retired.as_ref().map(|retired| RetiredTechnique {
                retired_technique: retired.clone(),
                replaced_by: replacements.get(&key.technique_concept_id).cloned(),
            }),
        });
    }

    Ok(Blinded {
        blinded_detections: detections,
        stale_sensor_components: stale_sensor_components(graph).await?,
    })
}

/// Errs on a graph the blindness checks cannot judge: one with no live sensor-file
/// environment, or with no current ATT&CK detection strategies.
async fn require_judgeable(graph: &dyn GraphReader) -> Result<(), DetectError> {
    let env = read(
        graph,
        &format!(
            "match $e isa monitored-environment; {} limit 1; fetch {{ \"id\": $e.concept-id }};",
            live("e")
        ),
        &[],
        &[],
    )
    .await?;
    if env.is_empty() {
        return Err(DetectError::NotJudgeable {
            resource: "sensor-file".into(),
            message: "no sensor file synced: sync one with `gecko sync-sensors` before \
                      checking blindness"
                .into(),
        });
    }
    if !has_detection_strategies(graph).await? {
        return Err(DetectError::NotJudgeable {
            resource: "attack-detection-strategies".into(),
            message: "no current ATT&CK detection data: the graph holds no detection strategies \
                      (ATT&CK v18 or later); sync or re-sync the ATT&CK bundle into this database, \
                      which an upgraded database needs before its first check"
                .into(),
        });
    }
    Ok(())
}

/// Whether any detection strategy is stored: ATT&CK has them from v18 on.
async fn has_detection_strategies(graph: &dyn GraphReader) -> Result<bool, DetectError> {
    let strategies = read(
        graph,
        "match strategy-detects (strategy: $s, technique: $t); limit 1; \
         fetch { \"id\": $s.concept-id };",
        &[],
        &[],
    )
    .await?;
    Ok(!strategies.is_empty())
}

/// The `blind_platforms` entries for the blind `platform`: one per listed analytic
/// there, none of which can run, sorted by analytic.
fn blind_analytics(
    platform: &str,
    analytics: &[AnalyticCheck],
) -> Result<Vec<BlindAnalytic>, DetectError> {
    analytics
        .iter()
        .map(|a| {
            Ok(BlindAnalytic {
                platform: platform.to_string(),
                analytic: a.analytic.clone(),
                no_log_sources: a.requirements.is_empty(),
                missing: missing_log_sources(a).map_err(DetectError::Malformed)?,
            })
        })
        .collect()
}

/// The greedy list of log sources to add, per declared platform, that lets the most
/// claims holding now that `actor` may see run their analytics, and the blind or
/// unassessed claims no log source can fix. Errors on a graph `blinded` cannot
/// judge.
pub async fn recommend_sources(
    graph: &dyn GraphReader,
    actor: &ActorId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SourceRecommendation, DetectError> {
    require_judgeable(graph).await?;
    let a = Assessment::read(graph, actor, now).await?;

    // (platform, log-source key) → (smallest spelling, every channel).
    let mut sources: BTreeMap<(String, String), (String, BTreeSet<String>)> = BTreeMap::new();
    let mut claim_refs = Vec::new();
    let mut pairs = Vec::new();
    let mut unfixable = Vec::new();
    for (key, facts) in &a.claims {
        let claim_ref = ClaimRef {
            concept_id: key.concept_id.clone(),
            technique: facts.technique.clone(),
            technique_concept_id: key.technique_concept_id.clone(),
        };
        let unfixable_entry = |platform: &str, reason| UnfixableClaim {
            claim: claim_ref.clone(),
            platform: platform.to_string(),
            reason,
        };
        let claim = claim_refs.len();
        for platform in &a.platforms {
            match a.status(key, platform) {
                PlatformStatus::Covered => continue,
                PlatformStatus::Unassessed => {
                    unfixable.push(unfixable_entry(platform, UnfixableReason::NoAnalytic));
                    continue;
                }
                PlatformStatus::Blind => {}
            }
            let analytics = blind_gap_sets(platform, a.analytics(key, platform), &mut sources);
            if analytics.is_empty() {
                unfixable.push(unfixable_entry(platform, UnfixableReason::NoRequirements));
            } else {
                pairs.push(recommend::BlindPair {
                    claim,
                    platform: platform.clone(),
                    analytics,
                });
            }
        }
        claim_refs.push(claim_ref);
    }

    let mut steps = Vec::new();
    for step in recommend::plan(&pairs).map_err(DetectError::Internal)? {
        let mut add = Vec::new();
        for k in &step.add {
            let (name, channels) = sources
                .get(&(step.platform.clone(), k.clone()))
                .ok_or_else(|| {
                    DetectError::Internal(format!(
                        "log source '{k}' on '{}' was never read",
                        step.platform
                    ))
                })?;
            add.push(LogSourceToAdd {
                log_source: name.clone(),
                key: k.clone(),
                channels: channels.iter().cloned().collect(),
            });
        }
        let unblinds = step
            .unblinds
            .iter()
            .map(|&i| claim_refs[pairs[i].claim].clone())
            .collect();
        steps.push(SourceStep {
            platform: step.platform,
            add,
            unblinds,
            cumulative_unblinded: step.cumulative_unblinded as u64,
        });
    }
    Ok(SourceRecommendation { steps, unfixable })
}

/// The missing log-source keys on the blind `platform` of each listed analytic
/// that has a requirement, recording each key's spelling and channels in
/// `sources`. An analytic with no live requirement contributes no set.
fn blind_gap_sets(
    platform: &str,
    analytics: &[AnalyticCheck],
    sources: &mut BTreeMap<(String, String), (String, BTreeSet<String>)>,
) -> Vec<BTreeSet<String>> {
    let mut sets = Vec::new();
    for analytic in analytics.iter().filter(|a| !a.requirements.is_empty()) {
        let mut keys = BTreeSet::new();
        for gap in missing(analytic) {
            let (display, all_channels) = sources
                .entry((platform.to_string(), gap.key.clone()))
                .or_insert_with(|| (gap.name.clone(), BTreeSet::new()));
            if gap.name < *display {
                *display = gap.name.clone();
            }
            all_channels.extend(gap.channels.iter().cloned());
            keys.insert(gap.key.clone());
        }
        sets.push(keys);
    }
    sets
}

/// The analytic's requirements no live sensor on its platform meets.
fn missing(analytic: &AnalyticCheck) -> impl Iterator<Item = &RequirementCheck> {
    analytic
        .requirements
        .iter()
        .filter(|r| r.status == RequirementStatus::Missing)
}

/// The analytic's missing requirements, grouped by log-source key: each key's
/// smallest trimmed spelling and the sorted names of the data components it would
/// serve, sorted by spelling.
fn missing_log_sources(analytic: &AnalyticCheck) -> Result<Vec<MissingLogSource>, String> {
    let mut groups: BTreeMap<&str, (&str, BTreeSet<&str>)> = BTreeMap::new();
    for gap in missing(analytic) {
        let component = gap.component.as_deref().ok_or_else(|| {
            format!(
                "a gap's data component has no name: analytic '{}', log source '{}'",
                analytic.concept_id, gap.name
            )
        })?;
        let (display, components) = groups
            .entry(&gap.key)
            .or_insert_with(|| (&gap.name, BTreeSet::new()));
        if gap.name.as_str() < *display {
            *display = &gap.name;
        }
        components.insert(component);
    }

    let mut missing: Vec<(&str, &str, BTreeSet<&str>)> = groups
        .into_iter()
        .map(|(key, (display, components))| (display, key, components))
        .collect();
    missing.sort();
    Ok(missing
        .into_iter()
        .map(|(display, _, components)| MissingLogSource {
            log_source: display.to_string(),
            data_components: components.into_iter().map(str::to_string).collect(),
        })
        .collect())
}

/// Each live sensor's fallback component that matches no live data component,
/// sorted by sensor and component.
async fn stale_sensor_components(
    graph: &dyn GraphReader,
) -> Result<Vec<StaleComponent>, DetectError> {
    let declared = read(
        graph,
        &format!(
            "match $s isa sensor, has covered-component-name $n; {} \
             fetch {{ \"sensor\": $s.title, \"component\": $n }};",
            live("s")
        ),
        &[],
        &[],
    )
    .await?;
    if declared.is_empty() {
        return Ok(Vec::new());
    }
    let keys: BTreeSet<String> = read(
        graph,
        &format!(
            "match $c isa data-component, has component-key $k; {} fetch {{ \"key\": $k }};",
            live("c")
        ),
        &[],
        &[],
    )
    .await?
    .iter()
    .map(|row| field(row, "key"))
    .collect::<Result<_, _>>()?;

    let mut stale = BTreeSet::new();
    for row in &declared {
        let component = field(row, "component")?;
        if !keys.contains(&component.to_lowercase()) {
            stale.insert((field(row, "sensor")?, component));
        }
    }
    Ok(stale
        .into_iter()
        .map(|(sensor, component)| StaleComponent { sensor, component })
        .collect())
}

/// `precision`'s `window`: a whole number of seconds in `1..=MAX_WINDOW_SECONDS`,
/// written as an integer or a whole float; anything else is refused with the value
/// as written.
fn window_arg(args: &Value) -> Result<PrecisionWindow, String> {
    PrecisionWindow::from_json(args.get("window").unwrap_or(&Value::Null))
        .map_err(|e| e.to_string())
}

/// The start of a trailing `window` ending at `occurred_at`, refused rather than
/// panicking when chrono cannot represent it.
fn window_cutoff(
    occurred_at: chrono::DateTime<chrono::Utc>,
    window: u64,
) -> Result<chrono::DateTime<chrono::Utc>, DetectError> {
    i64::try_from(window)
        .ok()
        .and_then(chrono::Duration::try_seconds)
        .and_then(|d| occurred_at.checked_sub_signed(d))
        .ok_or_else(|| {
            DetectError::invalid(
                "window",
                format!(
                    "precision 'window' of {window} seconds reaches before the earliest \
                     representable time"
                ),
            )
        })
}

/// True-positive precision of a detection over a trailing time window, computed
/// host-side from the dispositions recorded against it that `actor` may see, that
/// hold at the run's `occurred_at` and whose window started inside the trailing one.
pub async fn precision(
    graph: &dyn GraphReader,
    actor: &ActorId,
    now: chrono::DateTime<chrono::Utc>,
    req: PrecisionRequest,
) -> Result<Precision, DetectError> {
    let PrecisionRequest { logic_id, window } = req;
    let window = window.seconds();
    let cutoff = window_cutoff(now, window)?;

    let rows = graph
        .read(
            &format!(
                "given $l: string, $cut: datetime, $now: datetime, $actor: string; \
                 match $lc isa concept, has concept-id $lcid; $lcid == $l; \
                       $d isa alert-disposition, \
                         links (dispositioned-logic: $lc, disposition-belief: $bel), \
                         has detection-verdict $v; \
                       $bel has valid-from $since; $since >= $cut; \
                       {} {} \
                 fetch {{ \"verdict\": $v, \"method\": $bel.method }};",
                holds("$bel", "h", "now"),
                visible_to_actor("$bel", "v", "actor")
            ),
            &["l".into(), "cut".into(), "now".into(), "actor".into()],
            &[
                GraphValue::from(logic_id.as_str()),
                GraphValue::Datetime(cutoff),
                GraphValue::Datetime(now),
                GraphValue::from(actor.0.as_str()),
            ],
        )
        .await?;

    let verdicts = rows
        .iter()
        .map(|row| Ok((parse_verdict(row)?, method(row)?.tier())))
        .collect::<Result<Vec<_>, DetectError>>()?;

    Ok(Precision {
        logic_id,
        window_seconds: window,
        counts: rule_precision(verdicts),
    })
}

/// The counts of `verdicts`, each paired with its belief's tier: the totals, the
/// human-verified and other subtotals, and one row per tier present, strongest first.
pub(crate) fn rule_precision(
    verdicts: impl IntoIterator<Item = (DetectionVerdict, Tier)>,
) -> RulePrecision {
    let mut tiers: BTreeMap<Tier, VerdictCounts> = BTreeMap::new();
    let mut p = RulePrecision::default();
    for (verdict, tier) in verdicts {
        let subtotal = if is_human_verified(tier) {
            &mut p.human_verified
        } else {
            &mut p.not_human_verified
        };
        for c in [&mut p.totals, subtotal, tiers.entry(tier).or_default()] {
            match verdict {
                DetectionVerdict::TruePositive => c.true_positives += 1,
                DetectionVerdict::FalsePositive => c.false_positives += 1,
                DetectionVerdict::BenignTrue => c.benign_true += 1,
            }
        }
    }
    for c in [
        &mut p.totals,
        &mut p.human_verified,
        &mut p.not_human_verified,
    ] {
        c.precision = precision_ratio(c);
    }
    p.by_entrenchment = tiers
        .into_iter()
        .rev()
        .map(|(entrenchment, mut counts)| {
            counts.precision = precision_ratio(&counts);
            TierCounts {
                entrenchment,
                counts,
            }
        })
        .collect();
    p
}

/// Precision = TP / (TP + FP); `None` when there are no positives to score.
fn precision_ratio(c: &VerdictCounts) -> Option<f64> {
    let denom = c.true_positives + c.false_positives;
    (denom > 0).then_some(c.true_positives as f64 / denom as f64)
}

// ── argument + graph helpers ────────────────────────────────────────────────

fn req_str(args: &Value, field: &str) -> Result<String, String> {
    args.get(field)
        .and_then(Value::as_str)
        .map(String::from)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string argument '{field}'"))
}

/// The string id argument `field`, refused when missing, empty or blank.
fn req_id(args: &Value, field: &str) -> Result<String, String> {
    let id = req_str(args, field)?;
    request::non_blank(field, &id).map_err(|e| e.to_string())?;
    Ok(id)
}

/// The non-blank string `field`; absent or `null` is none.
fn opt_id(args: &Value, field: &str) -> Result<Option<String>, String> {
    args.get(field)
        .filter(|v| !v.is_null())
        .map(|_| req_id(args, field))
        .transpose()
}

/// The boolean `field`; absent or `null` is false.
fn opt_flag(args: &Value, field: &str) -> Result<bool, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(on)) => Ok(*on),
        Some(other) => {
            let shown = gecko_extension_api::shown(other);
            Err(format!(
                "argument '{field}' must be true or false, got {shown}"
            ))
        }
    }
}

/// The whole number `field`; absent or `null` is none.
fn opt_count(args: &Value, field: &str) -> Result<Option<usize>, String> {
    let Some(value) = args.get(field).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let count = value.as_u64().and_then(|n| usize::try_from(n).ok());
    count.map(Some).ok_or_else(|| {
        let shown = gecko_extension_api::shown(value);
        format!("argument '{field}' must be a whole number, got {shown}")
    })
}

/// The search of a `threats` call.
fn threats_request(args: &Value) -> Result<ThreatsRequest, String> {
    let kinds = args
        .get("kinds")
        .filter(|v| !v.is_null())
        .map(|_| req_strings(args, "kinds"))
        .transpose()?;
    let q = opt_id(args, "q")?;
    ThreatsRequest::new(
        q.as_deref(),
        opt_id(args, "technique")?,
        kinds.as_deref(),
        opt_flag(args, "include_retired")?,
        opt_flag(args, "include_named_together")?,
        opt_count(args, "limit")?,
    )
    .map_err(|e| e.to_string())
}

/// The RFC 3339 time `field`; absent or `null` is none.
fn opt_time(args: &Value, field: &str) -> Result<Option<DateTime>, String> {
    let Some(value) = args.get(field).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
        .map(|t| Some(t.to_utc()))
        .ok_or_else(|| {
            let shown = gecko_extension_api::shown(value);
            format!("argument '{field}' must be an RFC 3339 time, got {shown}")
        })
}

fn req_f64(args: &Value, field: &str) -> Result<f64, String> {
    args.get(field)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("missing required numeric argument '{field}'"))
}

/// The required array of strings `field`.
fn req_strings(args: &Value, field: &str) -> Result<Vec<String>, String> {
    let strings = args.get(field).and_then(Value::as_array).and_then(|items| {
        let strings = items.iter().map(|v| v.as_str().map(str::to_string));
        strings.collect::<Option<Vec<_>>>()
    });
    strings.ok_or_else(|| format!("argument '{field}' must be an array of strings"))
}

/// Parses an optional JSON string array of belief/episode ids into `MemId`s: absent or
/// `null` ⇒ empty, and a non-array or a non-string entry is an error naming the field.
fn mem_ids(args: &Value, field: &str) -> Result<Vec<MemId>, String> {
    let Some(value) = args.get(field).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| format!("argument '{field}' must be an array of id strings"))?;
    arr.iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_str().map(MemId::new).ok_or_else(|| {
                format!("argument '{field}' must be an array of id strings; [{i}] is {v}")
            })
        })
        .collect()
}

async fn ensure_concept(graph: &dyn GraphReader, concept_id: &str) -> Result<(), DetectError> {
    let rows = graph
        .read(
            "given $l: string; \
             match $c isa concept, has concept-id $cid; $cid == $l; \
             fetch { \"id\": $cid };",
            &["l".into()],
            &[GraphValue::from(concept_id)],
        )
        .await?;
    if rows.is_empty() {
        return Err(DetectError::NotFound {
            resource: "concept".into(),
            id: concept_id.to_string(),
            message: format!("no concept '{concept_id}' in the graph"),
        });
    }
    Ok(())
}

/// Errors with "no detection logic '<id>'" (the technique exists), "no technique
/// '<id>'" (the logic exists), "no detection logic … or technique …" (neither),
/// "… is deprecated (or revoked) with no replacement" or "… is revoked; ATT&CK
/// replaces it with …" unless the logic and a live technique with that attack-id
/// both exist.
async fn ensure_logic_and_technique(
    graph: &dyn GraphReader,
    logic_id: &str,
    technique_id: &str,
) -> Result<(), DetectError> {
    let logic_exists = !read(
        graph,
        "given $l: string; \
         match $lc isa concept, has concept-id $lcid; $lcid == $l; \
         fetch { \"id\": $lcid };",
        &["l"],
        &[logic_id],
    )
    .await?
    .is_empty();
    let technique_exists = !read(
        graph,
        "given $tech: string; \
         match $t isa attack-pattern, has attack-id $taid; $taid == $tech; \
         fetch { \"id\": $taid };",
        &["tech"],
        &[technique_id],
    )
    .await?
    .is_empty();
    match (logic_exists, technique_exists) {
        (true, true) => return Ok(()),
        (false, true) => {
            return Err(DetectError::NotFound {
                resource: "detection-logic".into(),
                id: logic_id.to_string(),
                message: format!("no detection logic '{logic_id}' in the graph"),
            });
        }
        _ => {}
    }

    // Several retired objects may share one retired-attack-id, so every match is read.
    let retired: BTreeSet<String> = read(
        graph,
        "given $tech: string; \
         match $t isa attack-pattern, has retired-attack-id $r; $r == $tech; \
         fetch { \"concept_id\": $t.concept-id };",
        &["tech"],
        &[technique_id],
    )
    .await?
    .iter()
    .map(|row| field(row, "concept_id"))
    .collect::<Result<_, _>>()?;
    if retired.is_empty() {
        return Err(if logic_exists {
            DetectError::NotFound {
                resource: "technique".into(),
                id: technique_id.to_string(),
                message: format!("no technique '{technique_id}' in the graph"),
            }
        } else {
            DetectError::NotFound {
                resource: "detection-logic".into(),
                id: logic_id.to_string(),
                message: format!(
                    "no detection logic '{logic_id}' or technique '{technique_id}' in the graph"
                ),
            }
        });
    }
    let replacements: BTreeSet<String> = live_replacements(graph, &retired, "attack-pattern")
        .await?
        .into_values()
        .collect();
    Err(DetectError::RetiredTechnique {
        technique_id: technique_id.to_string(),
        message: retired_technique_error(technique_id, &replacements),
    })
}

/// The refusal of a claim on the retired technique `technique_id`, naming each of
/// its live `replacements` (attack-ids) or saying it has none.
fn retired_technique_error(technique_id: &str, replacements: &BTreeSet<String>) -> String {
    retired_technique_message(technique_id, replacements, "claim that technique instead")
}

/// The retired-technique refusal, ending in `advice` when `replacements` names a
/// live technique to move to.
fn retired_technique_message(
    technique_id: &str,
    replacements: &BTreeSet<String>,
    advice: &str,
) -> String {
    if replacements.is_empty() {
        return format!(
            "technique '{technique_id}' is deprecated (or revoked) with no replacement"
        );
    }
    let names: Vec<String> = replacements.iter().map(|r| format!("'{r}'")).collect();
    format!(
        "technique '{technique_id}' is revoked; ATT&CK replaces it with {}; {advice}",
        names.join(" or ")
    )
}

/// The end of the `revoked-by` chain from `start` in `edges` (revoked concept id →
/// replacement concept id): the first id with no outgoing edge, which is `start`
/// itself when it has none, or `None` when the chain cycles.
fn replacement_of(edges: &BTreeMap<String, String>, start: &str) -> Option<String> {
    let mut visited = BTreeSet::new();
    let mut current = start;
    while let Some(next) = edges.get(current) {
        if !visited.insert(current) {
            return None;
        }
        current = next;
    }
    Some(current.to_string())
}

/// The live object that replaces a retired one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub concept_id: String,
    pub attack_id: String,
}

/// The attack-id of each of [`replacements`], keyed by the start's concept id.
pub(crate) async fn live_replacements(
    graph: &dyn GraphReader,
    starts: &BTreeSet<String>,
    kind: &str,
) -> Result<BTreeMap<String, String>, DetectError> {
    let found = replacements(graph, starts, kind).await?;
    Ok(found.into_iter().map(|(s, r)| (s, r.attack_id)).collect())
}

/// The live replacement of each concept in `starts` that has one, keyed by the start's
/// concept id. A replacement is the end of the start's `revoked-by` chain when that end is a
/// live `kind` (a fixed schema label) and carries an attack-id.
pub(crate) async fn replacements(
    graph: &dyn GraphReader,
    starts: &BTreeSet<String>,
    kind: &str,
) -> Result<BTreeMap<String, Replacement>, DetectError> {
    let mut edges = BTreeMap::new();
    for row in read(
        graph,
        "match revoked-by (revoked: $o, replacement: $n); \
         fetch { \"revoked\": $o.concept-id, \"replacement\": $n.concept-id };",
        &[],
        &[],
    )
    .await?
    {
        edges.insert(field(&row, "revoked")?, field(&row, "replacement")?);
    }

    let ends: BTreeMap<&String, String> = starts
        .iter()
        .filter_map(|start| replacement_of(&edges, start).map(|end| (start, end)))
        .collect();
    let end_ids: BTreeSet<&str> = ends.values().map(String::as_str).collect();
    let end_rows: Vec<Vec<&str>> = end_ids.iter().map(|id| vec![*id]).collect();
    let mut live_ends = BTreeMap::new();
    for row in read_rows(
        graph,
        &format!(
            "given $cid: string; \
             match $x isa {kind}, has concept-id $c, has attack-id $a; $c == $cid; {} \
             fetch {{ \"concept_id\": $c, \"attack_id\": $a }};",
            live("x")
        ),
        &["cid"],
        &end_rows,
    )
    .await?
    {
        live_ends.insert(field(&row, "concept_id")?, field(&row, "attack_id")?);
    }

    Ok(ends
        .into_iter()
        .filter_map(|(start, end)| {
            let attack_id = live_ends.get(&end)?.clone();
            let concept_id = end;
            Some((
                start.clone(),
                Replacement {
                    concept_id,
                    attack_id,
                },
            ))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::{RecordingEdges, ScriptedReader};
    use super::*;

    fn row(id: &str) -> Value {
        json!({ "id": id })
    }

    async fn existence(replies: Vec<Vec<Value>>) -> DetectError {
        let graph = ScriptedReader::new(replies);
        ensure_logic_and_technique(&graph, "detections/d", "T1")
            .await
            .expect_err("refused")
    }

    fn not_found(err: DetectError) -> (String, String) {
        match err {
            DetectError::NotFound { resource, id, .. } => (resource, id),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_missing_logic_is_not_found_on_detection_logic() {
        let err = existence(vec![vec![], vec![row("T1")]]).await;
        assert_eq!(
            err.to_string(),
            "no detection logic 'detections/d' in the graph"
        );
        assert_eq!(
            not_found(err),
            ("detection-logic".to_string(), "detections/d".to_string())
        );
    }

    #[tokio::test]
    async fn a_missing_technique_is_not_found_on_technique() {
        let err = existence(vec![vec![row("detections/d")], vec![], vec![]]).await;
        assert_eq!(err.to_string(), "no technique 'T1' in the graph");
        assert_eq!(not_found(err), ("technique".to_string(), "T1".to_string()));
    }

    #[test]
    fn visibility_arg_defaults_to_private() {
        assert_eq!(opt_visibility(&json!({})), Ok(Audience::Private));
        assert_eq!(
            opt_visibility(&json!({ "visibility": null })),
            Ok(Audience::Private)
        );
        assert_eq!(
            opt_visibility(&json!({ "visibility": "team" })),
            Ok(Audience::Team)
        );
        let req = claim_request(&json!({
            "logic_id": "d", "technique_id": "T1", "method": "external-tool",
            "confidence": 0.5, "visibility": "team",
        }))
        .expect("a claim");
        assert_eq!(req.visibility, Audience::Team);
        let req = disposition_request(&json!({
            "logic_id": "d", "verdict": "true-positive", "visibility": "team",
        }))
        .expect("a verdict");
        assert_eq!(req.visibility, Audience::Team);
    }

    fn claim_args() -> Value {
        json!({ "logic_id": "d", "technique_id": "T1", "method": "external-tool", "confidence": 0.5 })
    }

    /// `args` with `key` set to `value`.
    fn with(mut args: Value, key: &str, value: Value) -> Value {
        args.as_object_mut()
            .expect("an object")
            .insert(key.into(), value);
        args
    }

    const READERS: [&str; 3] = ["coverage_gaps", "blinded", "recommend_sources"];

    #[test]
    fn an_unknown_argument_is_refused_by_name() {
        let disposition = json!({ "logic_id": "d", "verdict": "true-positive" });
        for (func, args, key) in [
            (
                "claim",
                with(claim_args(), "visiblity", json!("team")),
                "visiblity",
            ),
            (
                "disposition",
                with(disposition, "evidance", json!([])),
                "evidance",
            ),
            (
                "precision",
                json!({ "logic_id": "d", "window": 60, "windows": 1 }),
                "windows",
            ),
        ] {
            let err = decode_detect_args(func, &args).expect_err(func);
            assert!(err.contains(&format!("\"{key}\"")), "{err}");
            assert!(err.contains("it accepts"), "{err}");
        }
        for func in READERS {
            let err = decode_detect_args(func, &json!({ "x": 1 })).expect_err(func);
            assert!(err.contains("\"x\""), "{err}");
            assert!(err.ends_with("it takes no arguments"), "{err}");
        }
    }

    #[test]
    fn an_unknown_argument_is_refused_even_when_null() {
        let args = with(claim_args(), "visiblity", Value::Null);
        let err = decode_detect_args("claim", &args).expect_err("refused");
        assert!(err.contains("\"visiblity\""), "{err}");
    }

    #[test]
    fn detect_args_must_be_an_object() {
        for func in DETECT_FNS {
            for args in [json!(null), json!([]), json!("s")] {
                let err = decode_detect_args(func, &args).expect_err(func);
                assert!(err.contains("must be a JSON object"), "{func}: {err}");
            }
        }
    }

    #[test]
    fn the_unknown_argument_is_named_before_a_missing_one() {
        let err = decode_detect_args("claim", &json!({ "zz": 1 })).expect_err("refused");
        assert!(err.contains("\"zz\""), "{err}");
        assert!(!err.contains("missing required"), "{err}");
    }

    #[test]
    fn decode_detect_args_accepts_each_function() {
        for func in READERS {
            assert_eq!(decode_detect_args(func, &json!({})), Ok(()), "{func}");
        }
        let claim = with(claim_args(), "visibility", json!("team"));
        let claim = with(claim, "evidence", json!(["mem/ep/1"]));
        assert_eq!(decode_detect_args("claim", &claim), Ok(()));
        let disposition = json!({
            "logic_id": "d",
            "verdict": "true-positive",
            "evidence": ["mem/ep/1"],
            "method": "human-assertion",
            "visibility": "team",
        });
        assert_eq!(decode_detect_args("disposition", &disposition), Ok(()));
        let precision = json!({ "logic_id": "d", "window": 60 });
        assert_eq!(decode_detect_args("precision", &precision), Ok(()));
        for args in [json!({}), json!(1)] {
            assert_eq!(
                decode_detect_args("nope", &args),
                Err("unknown detect function \"nope\"".to_string())
            );
        }
    }

    #[test]
    fn detect_arg_names_covers_every_detect_fn() {
        assert!(DETECT_FNS.iter().all(|f| detect_arg_names(f).is_some()));
        assert_eq!(detect_arg_names("nope"), None);
    }

    #[test]
    fn a_bad_visibility_arg_is_refused_by_name() {
        for bad in [json!("public"), json!(7)] {
            let err = opt_visibility(&json!({ "visibility": bad })).expect_err("refused");
            assert!(err.contains("'visibility'"), "{err}");
        }
    }

    #[test]
    fn claim_arguments_are_checked_in_their_documented_order() {
        let err = claim_request(&json!({})).expect_err("nothing given");
        assert!(err.contains("'logic_id'"), "{err}");
        let err = claim_request(&json!({ "logic_id": "d" })).expect_err("no technique");
        assert!(err.contains("'technique_id'"), "{err}");
        let err = claim_request(&json!({ "logic_id": "d", "technique_id": "T1" }))
            .expect_err("no confidence");
        assert!(err.contains("'confidence'"), "{err}");
        // A blank logic_id is named before any later argument.
        let err = claim_request(&json!({ "logic_id": "   " })).expect_err("blank");
        assert!(err.contains("logic_id"), "{err}");
        let err = precision_request(&json!({ "logic_id": "   ", "window": 0 })).expect_err("blank");
        assert!(err.contains("logic_id"), "{err}");
        let err = disposition_request(&json!({ "logic_id": "  ", "verdict": "maybe" }))
            .expect_err("blank");
        assert!(err.contains("logic_id"), "{err}");
        // An out-of-range confidence is named before a malformed evidence list.
        let err = claim_request(&json!({ "logic_id": "d", "technique_id": "T1",
            "method": "human-assertion", "confidence": 1.5, "evidence": "ev1" }))
        .expect_err("two faults");
        assert!(err.starts_with("confidence"), "{err}");
    }

    #[test]
    fn disposition_takes_an_explicit_method() {
        let req = disposition_request(
            &json!({ "logic_id": "d", "verdict": "true-positive", "method": "llm-synthesis" }),
        )
        .expect("valid");
        assert_eq!(req.method, Some(Method::LlmSynthesis));
    }

    #[test]
    fn disposition_refuses_a_bad_method() {
        for bad in [json!(""), json!("nope"), json!(3)] {
            let err = disposition_request(
                &json!({ "logic_id": "d", "verdict": "true-positive", "method": bad }),
            )
            .expect_err("refused");
            assert!(err.contains("method"), "{err}");
        }
    }

    #[tokio::test]
    async fn a_missing_logic_and_technique_is_not_found_on_detection_logic() {
        let err = existence(vec![vec![], vec![], vec![]]).await;
        assert_eq!(
            err.to_string(),
            "no detection logic 'detections/d' or technique 'T1' in the graph"
        );
        assert_eq!(not_found(err).0, "detection-logic");
    }

    #[tokio::test]
    async fn a_retired_technique_is_retired_technique() {
        let err = existence(vec![
            vec![row("detections/d")],
            vec![],
            vec![json!({ "concept_id": "techniques/old" })],
            vec![],
            vec![],
        ])
        .await;
        match err {
            DetectError::RetiredTechnique {
                technique_id,
                message,
            } => {
                assert_eq!(technique_id, "T1");
                assert_eq!(message, retired_technique_error("T1", &BTreeSet::new()));
            }
            other => panic!("expected RetiredTechnique, got {other:?}"),
        }
    }

    fn not_judgeable(err: DetectError) -> String {
        match err {
            DetectError::NotJudgeable { resource, .. } => resource,
            other => panic!("expected NotJudgeable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn no_sensor_file_is_not_judgeable_on_sensor_file() {
        let graph = ScriptedReader::new(vec![vec![]]);
        let err = require_judgeable(&graph).await.expect_err("refused");
        assert!(
            err.to_string().starts_with("no sensor file synced"),
            "{err}"
        );
        assert_eq!(not_judgeable(err), "sensor-file");
    }

    #[tokio::test]
    async fn no_strategies_is_not_judgeable_on_attack_detection_strategies() {
        let graph = ScriptedReader::new(vec![vec![row("env")], vec![]]);
        let err = require_judgeable(&graph).await.expect_err("refused");
        assert_eq!(not_judgeable(err), "attack-detection-strategies");
    }

    #[test]
    fn a_window_reaching_before_the_epoch_is_invalid_on_window() {
        match window_cutoff(chrono::DateTime::<chrono::Utc>::MIN_UTC, 1) {
            Err(DetectError::InvalidInput { field, .. }) => assert_eq!(field, "window"),
            other => panic!("expected InvalidInput on window, got {other:?}"),
        }
    }

    /// Each gap technique's tactics, and the tactic entries as JSON.
    type JsonGrouping = (BTreeMap<String, Vec<String>>, Vec<Value>);

    /// `group_by_tactic` with its tactic entries as JSON.
    fn group(
        pairs: &[Value],
        gaps: &BTreeMap<String, Option<String>>,
    ) -> Result<JsonGrouping, String> {
        let (tactics, by_tactic) = group_by_tactic(pairs, gaps)?;
        Ok((tactics, by_tactic.iter().map(|t| json!(t)).collect()))
    }

    /// `blind_analytics` as JSON, its failure as its message.
    fn analytics_json(platform: &str, analytics: &[AnalyticCheck]) -> Result<Vec<Value>, String> {
        blind_analytics(platform, analytics)
            .map(|entries| entries.iter().map(|e| json!(e)).collect())
            .map_err(|e| e.to_string())
    }

    fn ts(rfc3339: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(rfc3339)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn a_whole_float_window_is_read_as_an_integer() {
        assert_eq!(
            window_arg(&json!({ "window": 5.0 })).map(|w| w.seconds()),
            Ok(5)
        );
        assert_eq!(
            window_arg(&json!({ "window": MAX_WINDOW_SECONDS })).map(|w| w.seconds()),
            Ok(MAX_WINDOW_SECONDS)
        );
        assert_eq!(
            window_arg(&json!({ "window": 3155760000.0 })).map(|w| w.seconds()),
            Ok(MAX_WINDOW_SECONDS)
        );
    }

    #[test]
    fn a_window_outside_the_range_is_refused_naming_the_limit() {
        for args in [
            json!({ "window": 3155760001u64 }),
            json!({ "window": 3155760001.0 }),
            json!({ "window": 0 }),
            json!({ "window": 0.0 }),
            json!({ "window": -0.0 }),
            json!({ "window": -5 }),
            json!({ "window": 5.5 }),
            json!({}),
            json!({ "window": null }),
            json!({ "window": "60" }),
            json!({ "window": 1e20 }),
            json!({ "window": 100_000_000_000_000u64 }),
        ] {
            let err = window_arg(&args).expect_err(&args.to_string());
            assert!(
                err.contains("3155760000") && err.contains("window"),
                "{args}: {err}"
            );
        }
    }

    #[test]
    fn a_refused_window_is_shown_without_echoing_a_large_value() {
        let err = window_arg(&json!({ "window": "x".repeat(10_000) })).unwrap_err();
        assert!(err.len() < 300, "a {}-byte error", err.len());
    }

    #[test]
    fn window_cutoff_at_the_ceiling_is_100_julian_years_earlier() {
        assert_eq!(
            window_cutoff(ts("2026-11-27T00:00:00Z"), MAX_WINDOW_SECONDS).ok(),
            Some(ts("1926-11-27T00:00:00Z"))
        );
    }

    #[test]
    fn window_cutoff_chrono_cannot_represent_is_an_error() {
        let t = ts("2026-11-27T00:00:00Z");
        for (at, window) in [
            (chrono::DateTime::<chrono::Utc>::MIN_UTC, MAX_WINDOW_SECONDS),
            (t, 100_000_000_000_000),
            (t, u64::MAX),
        ] {
            let err = window_cutoff(at, window)
                .expect_err(&window.to_string())
                .to_string();
            assert!(err.contains("precision 'window' of"), "{err}");
        }
    }

    fn tactic_pair(tech: &str, tac: &str, tac_aid: Option<&str>) -> Value {
        json!({ "tech_cid": tech, "tac_cid": tac, "tac_aid": tac_aid,
                "shortname": format!("{tac}-short"), "name": format!("{tac} name") })
    }

    fn gaps(ids: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        ids.iter()
            .map(|(c, a)| (c.to_string(), a.map(str::to_string)))
            .collect()
    }

    #[test]
    fn gap_rows_sort_by_attack_id_then_concept_id() {
        let gap = |concept_id: &str, attack_id: Option<&str>| UndetectedTechnique {
            concept_id: concept_id.into(),
            attack_id: attack_id.map(str::to_string),
            sub_techniques: None,
            tactics: vec![],
        };
        let mut rows = vec![
            gap("c/b", Some("T2")),
            gap("c/z", None),
            gap("c/a", Some("T1")),
            gap("c/y", None),
        ];
        sort_gap_rows(&mut rows);
        let order: Vec<&str> = rows.iter().map(|r| r.concept_id.as_str()).collect();
        assert_eq!(order, ["c/a", "c/b", "c/y", "c/z"]);
    }

    #[test]
    fn group_by_tactic_counts_live_and_undetected() {
        let pairs = [
            tactic_pair("c/t2", "c/ta2", Some("TA2")),
            tactic_pair("c/t1", "c/ta2", Some("TA2")),
            tactic_pair("c/t1", "c/ta1", Some("TA1")),
        ];
        let (tactics, by_tactic) = group(&pairs, &gaps(&[("c/t1", Some("T1"))])).unwrap();
        assert_eq!(
            by_tactic,
            vec![
                json!({ "attack_id": "TA1", "concept_id": "c/ta1", "shortname": "c/ta1-short",
                        "name": "c/ta1 name", "live": 1, "undetected": 1, "techniques": ["T1"] }),
                json!({ "attack_id": "TA2", "concept_id": "c/ta2", "shortname": "c/ta2-short",
                        "name": "c/ta2 name", "live": 2, "undetected": 1, "techniques": ["T1"] }),
            ]
        );
        assert_eq!(tactics["c/t1"], vec!["TA1".to_string(), "TA2".to_string()]);
        assert!(
            !tactics.contains_key("c/t2"),
            "only gap techniques get a tactics list"
        );
    }

    #[test]
    fn group_by_tactic_counts_a_duplicate_pair_once() {
        let p = tactic_pair("c/t1", "c/ta1", Some("TA1"));
        let (tactics, by_tactic) = group(&[p.clone(), p], &gaps(&[("c/t1", Some("T1"))])).unwrap();
        assert_eq!(by_tactic[0]["live"], 1);
        assert_eq!(by_tactic[0]["undetected"], 1);
        assert_eq!(by_tactic[0]["techniques"], json!(["T1"]));
        assert_eq!(tactics["c/t1"], vec!["TA1".to_string()]);
    }

    #[test]
    fn group_by_tactic_keeps_a_fully_covered_tactic() {
        let (_, by_tactic) =
            group(&[tactic_pair("c/t1", "c/ta1", Some("TA1"))], &gaps(&[])).unwrap();
        assert_eq!(by_tactic[0]["live"], 1);
        assert_eq!(by_tactic[0]["undetected"], 0);
        assert_eq!(by_tactic[0]["techniques"], json!([]));
    }

    #[test]
    fn group_by_tactic_gives_a_titleless_tactic_a_null_name() {
        let mut p = tactic_pair("c/t1", "c/ta1", Some("TA1"));
        p.as_object_mut().unwrap().remove("name");
        let (_, by_tactic) = group(&[p], &gaps(&[])).unwrap();
        assert_eq!(by_tactic[0]["name"], Value::Null);
    }

    #[test]
    fn group_by_tactic_refuses_a_tactic_without_an_attack_id() {
        let err = group(&[tactic_pair("c/t1", "c/ta-x", None)], &gaps(&[])).unwrap_err();
        assert!(err.contains("c/ta-x"), "{err}");
    }

    #[test]
    fn group_by_tactic_lists_an_id_less_gap_technique_by_concept_id() {
        let (_, by_tactic) = group(
            &[tactic_pair("c/t-x", "c/ta1", Some("TA1"))],
            &gaps(&[("c/t-x", None)]),
        )
        .unwrap();
        assert_eq!(by_tactic[0]["undetected"], 1);
        assert_eq!(by_tactic[0]["techniques"], json!(["c/t-x"]));
    }

    #[test]
    fn retired_technique_error_names_every_replacement() {
        let two: BTreeSet<String> = ["T2".to_string(), "T3".to_string()].into();
        assert_eq!(
            retired_technique_error("T1", &two),
            "technique 'T1' is revoked; ATT&CK replaces it with 'T2' or 'T3'; claim that technique instead"
        );
        assert_eq!(
            retired_technique_error("T1", &BTreeSet::new()),
            "technique 'T1' is deprecated (or revoked) with no replacement"
        );
    }

    /// A requirement on log source `key` serving `component`, missing or collected.
    fn requirement(key: &str, component: Option<&str>, met: bool) -> RequirementCheck {
        RequirementCheck {
            name: key.to_string(),
            key: key.to_string(),
            channels: vec!["c".into()],
            component_concept_id: format!("component/{key}"),
            component: component.map(str::to_string),
            component_key: None,
            status: if met {
                RequirementStatus::CollectedByLogSource {
                    sensors: vec!["sensor/s".into()],
                }
            } else {
                RequirementStatus::Missing
            },
        }
    }

    fn check(
        attack_id: &str,
        concept_id: &str,
        requirements: Vec<RequirementCheck>,
    ) -> AnalyticCheck {
        AnalyticCheck {
            analytic: Some(attack_id.to_string()),
            concept_id: concept_id.to_string(),
            requirements,
        }
    }

    fn keys(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn gap_sets_skip_a_zero_requirement_analytic_beside_a_gapped_one() {
        let analytics = [
            check("AN1", "a/x", vec![]),
            check(
                "AN2",
                "a/y",
                vec![
                    requirement("a", Some("C"), false),
                    requirement("b", Some("C"), false),
                    requirement("z", Some("C"), true),
                ],
            ),
        ];
        assert_eq!(
            blind_gap_sets("Windows", &analytics, &mut BTreeMap::new()),
            vec![keys(&["a", "b"])]
        );
    }

    #[test]
    fn gap_sets_of_only_zero_requirement_analytics_are_empty() {
        let analytics = [check("AN1", "a/x", vec![]), check("AN2", "a/y", vec![])];
        assert!(blind_gap_sets("macOS", &analytics, &mut BTreeMap::new()).is_empty());
    }

    #[test]
    fn blind_analytics_shape_each_blind_analytic() {
        let analytics = [
            check(
                "AN0001",
                "a/x",
                vec![requirement("NSM:Flow", Some("Network Traffic"), false)],
            ),
            check("AN0002", "a/y", vec![]),
        ];
        assert_eq!(
            analytics_json("Windows", &analytics),
            Ok(vec![
                json!({ "platform": "Windows", "analytic": "AN0001", "no_log_sources": false,
                        "missing": [{ "log_source": "NSM:Flow", "data_components": ["Network Traffic"] }] }),
                json!({ "platform": "Windows", "analytic": "AN0002", "no_log_sources": true, "missing": [] }),
            ])
        );
    }

    #[test]
    fn only_missing_requirements_become_gaps_and_sources() {
        let analytics = [
            check(
                "AN1",
                "a/x",
                vec![
                    requirement("k1", Some("Process Creation"), false),
                    requirement("k2", Some("Command Execution"), true),
                    requirement("k3", Some("Process Creation"), false),
                ],
            ),
            check("AN2", "a/y", vec![]),
        ];
        let mut sources = BTreeMap::new();
        assert_eq!(
            blind_gap_sets("Windows", &analytics, &mut sources),
            vec![keys(&["k1", "k3"])]
        );
        assert_eq!(
            sources.keys().map(|(_, k)| k.as_str()).collect::<Vec<_>>(),
            ["k1", "k3"]
        );
        assert_eq!(
            analytics_json("Windows", &analytics),
            Ok(vec![
                json!({ "platform": "Windows", "analytic": "AN1", "no_log_sources": false,
                        "missing": [
                            { "log_source": "k1", "data_components": ["Process Creation"] },
                            { "log_source": "k3", "data_components": ["Process Creation"] },
                        ] }),
                json!({ "platform": "Windows", "analytic": "AN2", "no_log_sources": true,
                        "missing": [] }),
            ])
        );
    }

    #[test]
    fn a_gap_with_no_component_name_fails_blinded_only() {
        let analytics = [check("AN1", "a/x", vec![requirement("k1", None, false)])];
        let err = analytics_json("Windows", &analytics).expect_err("no component name");
        assert!(err.contains("has no name"), "{err}");
        assert!(err.contains("analytic 'a/x'"), "{err}");
        assert!(err.contains("log source '"), "{err}");
        assert_eq!(
            blind_gap_sets("Windows", &analytics, &mut BTreeMap::new()),
            vec![keys(&["k1"])]
        );
    }

    fn edges(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(from, to)| (from.to_string(), to.to_string()))
            .collect()
    }

    #[test]
    fn replacement_of_follows_a_chain_to_its_end() {
        let chain = edges(&[("a", "b"), ("b", "c")]);
        assert_eq!(replacement_of(&chain, "a"), Some("c".to_string()));
        assert_eq!(replacement_of(&chain, "b"), Some("c".to_string()));
    }

    #[test]
    fn replacement_of_a_cycle_is_none() {
        assert_eq!(replacement_of(&edges(&[("a", "b"), ("b", "a")]), "a"), None);
        assert_eq!(replacement_of(&edges(&[("a", "a")]), "a"), None);
    }

    #[test]
    fn replacement_of_an_id_with_no_edge_is_itself() {
        assert_eq!(
            replacement_of(&edges(&[("x", "y")]), "a"),
            Some("a".to_string())
        );
    }

    mod rule_precision_tests {
        use super::*;
        use DetectionVerdict::{BenignTrue as B, FalsePositive as F, TruePositive as T};
        use Tier::{Llm, ToolDerived, UserStated};
        use proptest::prelude::*;

        fn counts(tp: u64, fp: u64, bt: u64, p: Option<f64>) -> VerdictCounts {
            VerdictCounts {
                true_positives: tp,
                false_positives: fp,
                benign_true: bt,
                precision: p,
            }
        }

        #[test]
        fn rule_precision_scores_positives() {
            let score = |verdicts: &[DetectionVerdict]| {
                rule_precision(verdicts.iter().map(|v| (*v, Llm)))
                    .totals
                    .precision
            };
            assert_eq!(score(&[T, T, T, F]), Some(0.75));
            assert_eq!(score(&[]), None);
            assert_eq!(score(&[T, T]), Some(1.0));
            assert_eq!(score(&[F]), Some(0.0));
        }

        #[test]
        fn rule_precision_splits_human_from_other_tiers() {
            let p = rule_precision([
                (T, UserStated),
                (T, UserStated),
                (F, Llm),
                (B, Llm),
                (T, ToolDerived),
                (F, Llm),
            ]);
            assert_eq!(p.totals, counts(3, 2, 1, Some(0.6)));
            assert_eq!(p.human_verified, counts(2, 0, 0, Some(1.0)));
            assert_eq!(p.not_human_verified, counts(1, 2, 1, Some(1.0 / 3.0)));
            let tiers: Vec<_> = p.by_entrenchment.iter().map(|t| t.entrenchment).collect();
            assert_eq!(tiers, [UserStated, ToolDerived, Llm]);
            assert_eq!(p.by_entrenchment[2].counts, counts(0, 2, 1, Some(0.0)));
        }

        #[test]
        fn a_tier_with_only_benign_verdicts_has_a_null_precision_row() {
            let p = rule_precision([(B, Llm), (T, UserStated)]);
            assert_eq!(p.by_entrenchment[1].entrenchment, Llm);
            assert_eq!(p.by_entrenchment[1].counts, counts(0, 0, 1, None));
        }

        #[test]
        fn no_verdicts_give_empty_buckets() {
            assert_eq!(rule_precision([]), RulePrecision::default());
            assert!(rule_precision([]).by_entrenchment.is_empty());
        }

        async fn read_precision(rows: Vec<Value>) -> (Result<Precision, DetectError>, String) {
            let graph = ScriptedReader::new(vec![rows]);
            let req = PrecisionRequest::new("detections/a".into(), PrecisionWindow::DEFAULT)
                .expect("request");
            let out = precision(&graph, &ActorId::new("a"), chrono::Utc::now(), req).await;
            let query = graph.calls()[0].0.clone();
            (out, query)
        }

        #[tokio::test]
        async fn precision_splits_verdicts_by_tier() {
            let (out, _) = read_precision(vec![
                json!({ "verdict": "true-positive", "method": "human-assertion" }),
                json!({ "verdict": "false-positive", "method": "llm-synthesis" }),
                json!({ "verdict": "benign-true", "method": "llm-synthesis" }),
                json!({ "verdict": "true-positive", "method": "external-tool" }),
            ])
            .await;
            let p = out.expect("precision").counts;
            assert_eq!(p.totals, counts(2, 1, 1, Some(2.0 / 3.0)));
            assert_eq!(p.human_verified, counts(1, 0, 0, Some(1.0)));
            let tiers: Vec<_> = p.by_entrenchment.iter().map(|t| t.entrenchment).collect();
            assert_eq!(tiers, [UserStated, ToolDerived, Llm]);
        }

        #[tokio::test]
        async fn precision_refuses_an_unknown_verdict() {
            let (out, _) = read_precision(vec![
                json!({ "verdict": "maybe", "method": "llm-synthesis" }),
            ])
            .await;
            assert!(matches!(out, Err(DetectError::Malformed(_))), "{out:?}");
        }

        #[tokio::test]
        async fn precision_refuses_a_method_it_cannot_read() {
            for method in [
                json!("guru"),
                json!(["human-assertion"]),
                json!(3),
                json!(null),
            ] {
                let (out, _) = read_precision(vec![
                    json!({ "verdict": "true-positive", "method": method }),
                ])
                .await;
                assert!(
                    matches!(out, Err(DetectError::Malformed(_))),
                    "{method}: {out:?}"
                );
            }
        }

        fn pairs() -> impl Strategy<Value = Vec<(DetectionVerdict, Tier)>> {
            proptest::collection::vec(
                (0..3usize, 0..3usize).prop_map(|(v, t)| (DetectionVerdict::ALL[v], Tier::ALL[t])),
                0..40,
            )
        }

        fn ratio(c: &VerdictCounts) -> Option<f64> {
            let denom = c.true_positives + c.false_positives;
            (denom > 0).then_some(c.true_positives as f64 / denom as f64)
        }

        fn sum<'a>(it: impl Iterator<Item = &'a VerdictCounts>) -> (u64, u64, u64) {
            it.fold((0, 0, 0), |(t, f, b), c| {
                (
                    t + c.true_positives,
                    f + c.false_positives,
                    b + c.benign_true,
                )
            })
        }

        fn triple(c: &VerdictCounts) -> (u64, u64, u64) {
            (c.true_positives, c.false_positives, c.benign_true)
        }

        proptest! {
            #![proptest_config(crate::prop::prop_config(256))]

            #[test]
            fn rule_precision_partitions_its_totals(input in pairs()) {
                let p = rule_precision(input.clone());
                let count = |v| input.iter().filter(|(x, _)| *x == v).count() as u64;
                prop_assert_eq!(triple(&p.totals), (count(T), count(F), count(B)));
                prop_assert_eq!(
                    sum([&p.human_verified, &p.not_human_verified].into_iter()),
                    triple(&p.totals)
                );
                prop_assert_eq!(sum(p.by_entrenchment.iter().map(|r| &r.counts)), triple(&p.totals));
                for row in &p.by_entrenchment {
                    prop_assert_ne!(triple(&row.counts), (0, 0, 0));
                    prop_assert_eq!(row.counts.precision, ratio(&row.counts));
                }
                for w in p.by_entrenchment.windows(2) {
                    prop_assert!(w[0].entrenchment > w[1].entrenchment);
                }
                for c in [&p.totals, &p.human_verified, &p.not_human_verified] {
                    prop_assert_eq!(c.precision, ratio(c));
                }
            }
        }
    }

    #[test]
    fn req_str_rejects_missing_and_empty() {
        let args = json!({ "a": "x", "b": "" });
        assert_eq!(req_str(&args, "a").unwrap(), "x");
        assert!(req_str(&args, "b").is_err());
        assert!(req_str(&args, "missing").is_err());
    }

    #[test]
    fn mem_ids_parses_string_array() {
        let args = json!({ "evidence": ["mem/ep/1", "mem/ep/2"] });
        let ids = mem_ids(&args, "evidence").unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0].0, "mem/ep/1");
        assert!(mem_ids(&args, "absent").unwrap().is_empty());
        assert!(
            mem_ids(&json!({ "evidence": null }), "evidence")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn mem_ids_rejects_a_non_array_or_a_non_string_entry() {
        let e = mem_ids(&json!({ "evidence": "mem/ep/1" }), "evidence").unwrap_err();
        assert!(e.contains("'evidence'"), "{e}");
        let e = mem_ids(&json!({ "evidence": ["mem/ep/1", 7] }), "evidence").unwrap_err();
        assert!(e.contains("'evidence'") && e.contains("[1]"), "{e}");
    }

    /// A store counting the snapshots it opens and the reads it answers directly;
    /// every read fails, so a detect call stops at its first read.
    #[derive(Default)]
    struct CountingStore {
        snapshots: std::sync::atomic::AtomicUsize,
        direct_reads: std::sync::atomic::AtomicUsize,
    }

    impl CountingStore {
        fn counts(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::SeqCst;
            (self.snapshots.load(SeqCst), self.direct_reads.load(SeqCst))
        }
    }

    #[async_trait::async_trait]
    impl GraphReader for CountingStore {
        async fn read(
            &self,
            _query: &str,
            _vars: &[String],
            _row: &[GraphValue],
        ) -> Result<Vec<Value>, gecko_extension_api::EpistemicError> {
            self.direct_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(gecko_extension_api::EpistemicError::Storage(
                "direct".into(),
            ))
        }
    }

    #[async_trait::async_trait]
    impl GraphSnapshots for CountingStore {
        async fn snapshot(
            &self,
        ) -> Result<Box<dyn GraphReader + '_>, gecko_extension_api::EpistemicError> {
            self.snapshots
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(FailingReader))
        }
    }

    /// A snapshot whose every read fails.
    struct FailingReader;

    #[async_trait::async_trait]
    impl GraphReader for FailingReader {
        async fn read(
            &self,
            _query: &str,
            _vars: &[String],
            _row: &[GraphValue],
        ) -> Result<Vec<Value>, gecko_extension_api::EpistemicError> {
            Err(gecko_extension_api::EpistemicError::Storage(
                "snapshot".into(),
            ))
        }
    }

    /// An edge writer no call in these tests may reach.
    struct NoEdges;

    #[async_trait::async_trait]
    impl LedgerEdgeWriter for NoEdges {
        async fn assert_with_edges(
            &self,
            _ctx: &RunContext,
            _draft: Draft,
            _edges: &[BeliefEdge],
        ) -> Result<MemId, gecko_extension_api::EpistemicError> {
            panic!("no write expected")
        }

        async fn end_with_edges(
            &self,
            _ctx: &RunContext,
            _req: EdgedEnd,
        ) -> Result<Ended, gecko_extension_api::EpistemicError> {
            panic!("no write expected")
        }
    }

    #[tokio::test]
    async fn each_detect_read_opens_one_snapshot_and_writes_open_none() {
        let ctx = ctx();
        for (func, args) in [
            ("coverage_gaps", json!({})),
            ("blinded", json!({})),
            ("recommend_sources", json!({})),
            ("precision", json!({ "logic_id": "d", "window": 60 })),
        ] {
            let store = CountingStore::default();
            dispatch(
                &store,
                &NoEdges,
                &ctx,
                Access::Unrestricted,
                func,
                args.clone(),
            )
            .await
            .expect_err("fails at the read");
            dispatch(&store, &NoEdges, &ctx, Access::Unrestricted, func, args)
                .await
                .expect_err("fails at the read");
            assert_eq!(store.counts(), (2, 0), "{func}: (snapshots, direct reads)");
        }
        for (func, args) in [
            (
                "claim",
                json!({ "logic_id": "d", "technique_id": "T1",
                        "method": "external-tool", "confidence": 0.9 }),
            ),
            (
                "promote_claim",
                json!({ "belief_id": "mem/b", "method": "human-assertion",
                        "confidence": 0.9, "reason": "reviewed" }),
            ),
            (
                "disposition",
                json!({ "logic_id": "d", "verdict": "true-positive" }),
            ),
            (
                "revise_disposition",
                json!({ "belief_id": "mem/b", "verdict": "false-positive",
                        "reason": "reviewed" }),
            ),
        ] {
            let store = CountingStore::default();
            dispatch(&store, &NoEdges, &ctx, Access::Unrestricted, func, args)
                .await
                .expect_err("fails at the read");
            let (snapshots, direct) = store.counts();
            assert_eq!(snapshots, 0, "{func} opens no snapshot");
            assert!(direct >= 1, "{func} reads the store");
        }
        let store = CountingStore::default();
        dispatch(
            &store,
            &NoEdges,
            &ctx,
            Access::Unrestricted,
            "blinded",
            json!({ "x": 1 }),
        )
        .await
        .expect_err("refused");
        assert_eq!(store.counts(), (0, 0), "a refused call opens nothing");
    }

    fn ctx() -> RunContext {
        RunContext::new(
            ActorId::new("a"),
            gecko_extension_api::ProvenanceSource::Manual,
            chrono::Utc::now(),
        )
        .with_class(ActorClass::Human)
    }

    fn promote_request(visibility: Option<Audience>) -> PromoteClaimRequest {
        PromoteClaimRequest::new(
            "mem/belief/old".into(),
            None,
            Some(Method::HumanAssertion),
            0.9,
            vec![MemId::new("mem/ep/1")],
            visibility,
            "analyst reviewed the rule".into(),
        )
        .expect("a valid request")
    }

    /// An edge-read row for logic `d` on the technique concept `c/t1`, live with
    /// attack-id `T1059`.
    fn live_claim_row() -> Value {
        json!({ "concept_id": "detections/d", "technique_concept_id": "c/t1",
                "technique": "T1059", "retired": null, "revoked": null,
                "deprecated": null, "retired_at": null, "procedures": [] })
    }

    #[test]
    fn promote_request_refuses_blank_reason_and_belief_id() {
        let new = |belief_id: &str, reason: &str| {
            PromoteClaimRequest::new(
                belief_id.into(),
                None,
                Some(Method::HumanAssertion),
                0.9,
                vec![],
                None,
                reason.into(),
            )
        };
        for (belief_id, reason, field) in [(" ", "why", "belief_id"), ("mem/b", "  ", "reason")] {
            match new(belief_id, reason).expect_err(field) {
                DetectError::InvalidInput { field: got, .. } => assert_eq!(got, field),
                other => panic!("expected InvalidInput on {field}, got {other:?}"),
            }
        }
        match PromoteClaimRequest::new(
            "mem/b".into(),
            None,
            Some(Method::HumanAssertion),
            1.5,
            vec![],
            None,
            "why".into(),
        )
        .expect_err("confidence")
        {
            DetectError::InvalidInput { field, .. } => assert_eq!(field, "confidence"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        let dup = vec![MemId::new("mem/ep/1"), MemId::new("mem/ep/1")];
        match PromoteClaimRequest::new(
            "mem/b".into(),
            None,
            Some(Method::HumanAssertion),
            0.9,
            dup,
            None,
            "why".into(),
        )
        .expect_err("evidence")
        {
            DetectError::InvalidInput { field, .. } => assert_eq!(field, "evidence"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn promote_claim_writes_the_edge_again_over_the_same_window() {
        let graph = ScriptedReader::new(vec![vec![live_claim_row()]]);
        let edges = RecordingEdges::default();
        let reply = promote_claim(
            &graph,
            &edges,
            &ctx(),
            promote_request(Some(Audience::Team)),
        )
        .await
        .expect("promoted");
        assert_eq!(
            reply,
            PromoteClaimReply {
                belief_id: RecordingEdges::SUCCESSOR.into(),
                replaced: "mem/belief/old".into(),
                edge_id: RecordingEdges::EDGE.into(),
                logic_id: "detections/d".into(),
                technique_id: "T1059".into(),
                procedure: None,
                undermined: Ok(Default::default()).into(),
            }
        );
        let (query, bound) = &graph.calls()[0];
        assert!(
            query.contains(&visible_to_actor("$b", "c", "actor")),
            "{query}"
        );
        assert_eq!(
            bound,
            &vec![GraphValue::from("mem/belief/old"), GraphValue::from("a"),]
        );

        let calls = edges.ended();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.end.id, MemId::new("mem/belief/old"));
        assert_eq!(call.end.effective_at, None);
        let draft = call.end.successor.as_ref().expect("a successor");
        assert_eq!((draft.valid_from, draft.valid_to), (None, None));
        assert_eq!(draft.method, Some(Method::HumanAssertion));
        assert_eq!(
            call.end.reason.as_deref(),
            Some("analyst reviewed the rule")
        );
        assert_eq!(draft.evidence, vec![MemId::new("mem/ep/1")]);
        assert!(call.dropped.is_empty(), "{:?}", call.dropped);
        assert_eq!(
            call.written,
            vec![BeliefEdge {
                relation: "technique-detection".into(),
                players: vec![
                    ("detecting-logic".into(), GraphValue::from("detections/d")),
                    ("detected-technique".into(), GraphValue::from("T1059")),
                ],
                attrs: vec![],
            }]
        );
        assert_eq!(
            draft.text,
            "detection 'detections/d' detects technique 'T1059' (confidence 0.9)"
        );
        assert_eq!(draft.confidence, Some(0.9));
        assert_eq!(draft.visibility, Some(Audience::Team));
    }

    #[tokio::test]
    async fn promote_absent_visibility_inherits() {
        let graph = ScriptedReader::new(vec![vec![live_claim_row()]]);
        let edges = RecordingEdges::default();
        promote_claim(&graph, &edges, &ctx(), promote_request(None))
            .await
            .expect("promoted");
        assert_eq!(
            edges.ended()[0]
                .end
                .successor
                .as_ref()
                .expect("a successor")
                .visibility,
            None
        );
    }

    #[tokio::test]
    async fn promote_missing_claim_is_not_found() {
        let graph = ScriptedReader::new(vec![vec![]]);
        let edges = RecordingEdges::default();
        let err = promote_claim(&graph, &edges, &ctx(), promote_request(None))
            .await
            .expect_err("no claim");
        let message = err.to_string();
        assert!(message.contains("mem/belief/old"), "{message}");
        assert!(message.contains("not visible"), "{message}");
        assert_eq!(
            not_found(err),
            ("claim".to_string(), "mem/belief/old".to_string())
        );
        assert!(edges.ended().is_empty());
    }

    #[tokio::test]
    async fn promote_two_edges_is_malformed() {
        let mut other = live_claim_row();
        other["technique_concept_id"] = json!("c/t2");
        let graph = ScriptedReader::new(vec![vec![live_claim_row(), other]]);
        let edges = RecordingEdges::default();
        match promote_claim(&graph, &edges, &ctx(), promote_request(None))
            .await
            .expect_err("two edges")
        {
            DetectError::Malformed(message) => {
                assert!(message.contains("mem/belief/old"), "{message}");
                assert!(
                    message.contains("has 2 technique-detection edges"),
                    "{message}"
                );
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
        assert!(edges.ended().is_empty());
    }

    #[tokio::test]
    async fn promote_refuses_a_revoked_technique_without_retargeting() {
        // The scripted reads stop at the replacement lookup: a lookup of `T9999`
        // by id, which could land on a live successor, would be an unscripted read.
        let graph = ScriptedReader::new(vec![
            vec![
                json!({ "concept_id": "detections/d", "technique_concept_id": "c/t-old",
                         "retired": "T9999", "revoked": true, "procedures": [] }),
            ],
            vec![json!({ "revoked": "c/t-old", "replacement": "c/t-new" })],
            vec![json!({ "concept_id": "c/t-new", "attack_id": "T1001" })],
        ]);
        let edges = RecordingEdges::default();
        match promote_claim(&graph, &edges, &ctx(), promote_request(None))
            .await
            .expect_err("retired")
        {
            DetectError::RetiredTechnique {
                technique_id,
                message,
            } => {
                assert_eq!(technique_id, "T9999");
                assert!(message.contains("'T9999'"), "{message}");
                assert!(message.contains("'T1001'"), "{message}");
                assert!(
                    message.contains("claim a live replacement and end this claim"),
                    "{message}"
                );
                assert!(
                    !message.contains("claim that technique instead"),
                    "{message}"
                );
            }
            other => panic!("expected RetiredTechnique, got {other:?}"),
        }
        assert!(edges.ended().is_empty());
        let calls = graph.calls();
        assert_eq!(
            calls[2].1,
            vec![GraphValue::from("c/t-new")],
            "the replacement is looked up by the revoked-by chain's concept id"
        );
    }

    #[tokio::test]
    async fn promote_refuses_a_technique_without_an_attack_id_by_concept_id() {
        let graph = ScriptedReader::new(vec![
            vec![
                json!({ "concept_id": "detections/d", "technique_concept_id": "c/t-old", "procedures": [] }),
            ],
            vec![],
            vec![],
        ]);
        let edges = RecordingEdges::default();
        match promote_claim(&graph, &edges, &ctx(), promote_request(None))
            .await
            .expect_err("no attack-id")
        {
            DetectError::RetiredTechnique {
                technique_id,
                message,
            } => {
                assert_eq!(technique_id, "c/t-old");
                assert_eq!(
                    message,
                    "cannot promote claim 'mem/belief/old': technique 'c/t-old' is no longer live"
                );
            }
            other => panic!("expected RetiredTechnique, got {other:?}"),
        }
        assert!(edges.ended().is_empty());
    }

    /// catches: an agent's method taken or dropped in silence, a claim of a human that says
    /// nothing of its method, and a check that reads the graph first.
    #[test]
    fn a_method_is_a_humans_to_name() {
        let agent = ctx().with_class(ActorClass::Agent);
        let field = |out: Result<Option<Method>, DetectError>| match out {
            Err(DetectError::InvalidInput { field, .. }) => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        };
        for named in Method::ALL {
            assert_eq!(
                drafted_method(&ctx(), Some(named), VERDICT_METHOD).expect("a human's"),
                Some(named)
            );
            assert_eq!(field(drafted_method(&agent, Some(named), None)), "method");
        }
        assert_eq!(field(drafted_method(&ctx(), None, None)), "method");
        let default = drafted_method(&ctx(), None, VERDICT_METHOD).expect("the default");
        assert_eq!(default, Some(Method::HumanAssertion));
        let agents = drafted_method(&agent, None, VERDICT_METHOD).expect("an agent's");
        assert_eq!(agents, None);
    }

    #[tokio::test]
    async fn an_agents_method_is_refused_by_every_write_before_any_read() {
        let agent = ctx().with_class(ActorClass::Agent);
        for (func, args) in [
            ("claim", claim_args()),
            ("promote_claim", promote_args()),
            (
                "disposition",
                json!({ "logic_id": "d", "verdict": "true-positive", "method": "external-tool" }),
            ),
            (
                "revise_disposition",
                with(revise_args(), "method", json!("external-tool")),
            ),
        ] {
            let store = CountingStore::default();
            let err = dispatch(&store, &NoEdges, &agent, Access::Unrestricted, func, args)
                .await
                .expect_err("refused");
            assert!(err.contains("names no method"), "{func}: {err}");
            assert_eq!(store.counts(), (0, 0), "{func}");
        }
    }

    fn promote_args() -> Value {
        json!({ "belief_id": "mem/belief/old", "method": "human-assertion",
                "confidence": 0.9, "reason": "reviewed" })
    }

    #[test]
    fn promote_claim_bridge_refuses_an_unknown_argument() {
        let err = decode_detect_args(
            "promote_claim",
            &with(promote_args(), "reasons", json!("x")),
        )
        .expect_err("refused");
        assert!(err.contains("\"reasons\""), "{err}");
        assert!(
            err.contains(
                "belief_id, procedure_id, method, confidence, evidence, visibility, reason"
            ),
            "{err}"
        );
        decode_detect_args("promote_claim", &promote_args()).expect("accepted");
        let err = decode_detect_args(
            "promote_claim",
            &json!({ "belief_id": "b", "method": "human-assertion", "reason": "r" }),
        )
        .expect_err("confidence is required");
        assert!(err.contains("'confidence'"), "{err}");
        let err = decode_detect_args("promote_claim", &with(promote_args(), "reason", json!(" ")))
            .expect_err("blank reason");
        assert!(err.contains("reason"), "{err}");
    }

    #[test]
    fn promote_claim_bridge_visibility_absent_inherits() {
        assert_eq!(opt_visibility_inherit(&json!({})), Ok(None));
        assert_eq!(
            opt_visibility_inherit(&json!({ "visibility": null })),
            Ok(None)
        );
        assert_eq!(
            opt_visibility_inherit(&json!({ "visibility": "team" })),
            Ok(Some(Audience::Team))
        );
        assert!(opt_visibility_inherit(&json!({ "visibility": "public" })).is_err());
        let DetectCall::PromoteClaim(req) =
            decode_detect_call("promote_claim", &promote_args()).expect("decoded")
        else {
            panic!("a promote_claim call");
        };
        assert_eq!(req.visibility, None);
    }

    #[test]
    fn host_imports_list_promote_claim() {
        use gecko_extension_api::GeckoExtension;
        let names: Vec<String> = crate::CyberGecko::new()
            .host_imports()
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert!(names.contains(&"promote_claim".to_string()), "{names:?}");
        assert!(DETECT_FNS.contains(&"promote_claim"));
    }

    fn revise_request(
        verdict: DetectionVerdict,
        visibility: Option<Audience>,
    ) -> ReviseDispositionRequest {
        ReviseDispositionRequest::new(
            "mem/belief/verdict".into(),
            verdict,
            Some(Method::HumanAssertion),
            vec![MemId::new("mem/ep/1")],
            visibility,
            "analyst triaged the alert".into(),
        )
        .expect("a valid request")
    }

    fn verdict_row(verdict: &str) -> Value {
        json!({ "concept_id": "detections/d", "verdict": verdict })
    }

    /// The reads of a revision of a verdict on `detections/d`: the edge, then the
    /// logic's existence.
    fn revise_reads(verdict: &str) -> ScriptedReader {
        ScriptedReader::new(vec![
            vec![verdict_row(verdict)],
            vec![json!({ "id": "detections/d" })],
        ])
    }

    #[test]
    fn revise_request_refuses_blank_reason() {
        let new = |belief_id: &str, reason: &str, evidence: Vec<MemId>| {
            ReviseDispositionRequest::new(
                belief_id.into(),
                DetectionVerdict::TruePositive,
                Some(Method::HumanAssertion),
                evidence,
                None,
                reason.into(),
            )
        };
        for (belief_id, reason, field) in [(" ", "why", "belief_id"), ("mem/b", "  ", "reason")] {
            match new(belief_id, reason, vec![]).expect_err(field) {
                DetectError::InvalidInput { field: got, .. } => assert_eq!(got, field),
                other => panic!("expected InvalidInput on {field}, got {other:?}"),
            }
        }
        let dup = vec![MemId::new("mem/ep/1"), MemId::new("mem/ep/1")];
        match new("mem/b", "why", dup).expect_err("evidence") {
            DetectError::InvalidInput { field, .. } => assert_eq!(field, "evidence"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_verdict_revision_carries_assumptions_unmarked() {
        let edges = RecordingEdges::default();
        revise_disposition(
            &revise_reads("true-positive"),
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, None),
        )
        .await
        .expect("revised");

        let kept: Vec<(bool, bool, bool)> = edges
            .ended()
            .iter()
            .map(|c| (c.keep_assumptions, c.keep_others, c.end.same_claim))
            .collect();
        assert_eq!(kept, [(true, false, false)]);
    }

    /// catches: a promotion that loses the assumptions, the mark, or an edge the claim has
    /// beside its technique.
    #[tokio::test]
    async fn a_promotion_carries_assumptions_and_the_mark() {
        let edges = RecordingEdges::default();
        promote_claim(
            &ScriptedReader::new(vec![vec![live_claim_row()]]),
            &edges,
            &ctx(),
            promote_request(None),
        )
        .await
        .expect("promoted");

        let kept: Vec<(bool, bool, bool)> = edges
            .ended()
            .iter()
            .map(|c| (c.keep_assumptions, c.keep_others, c.end.same_claim))
            .collect();
        assert_eq!(kept, [(true, true, true)]);
    }

    #[tokio::test]
    async fn revise_writes_the_new_verdict_on_the_edge() {
        let graph = revise_reads("true-positive");
        let edges = RecordingEdges::default();
        let reply = revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, Some(Audience::Team)),
        )
        .await
        .expect("revised");
        assert_eq!(
            reply,
            ReviseDispositionReply {
                belief_id: RecordingEdges::SUCCESSOR.into(),
                replaced: "mem/belief/verdict".into(),
                edge_id: RecordingEdges::EDGE.into(),
                logic_id: "detections/d".into(),
                verdict: DetectionVerdict::FalsePositive,
            }
        );
        let (query, bound) = &graph.calls()[0];
        assert!(
            query.contains(&visible_to_actor("$b", "c", "actor")),
            "{query}"
        );
        assert_eq!(
            bound,
            &vec![
                GraphValue::from("mem/belief/verdict"),
                GraphValue::from("a")
            ]
        );
        assert_eq!(
            graph.calls()[1].1,
            vec![GraphValue::from("detections/d")],
            "the logic's existence is checked by its own id"
        );

        let calls = edges.ended();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.end.id, MemId::new("mem/belief/verdict"));
        assert_eq!(call.end.effective_at, None);
        let draft = call.end.successor.as_ref().expect("a successor");
        assert_eq!((draft.valid_from, draft.valid_to), (None, None));
        assert_eq!(draft.method, Some(Method::HumanAssertion));
        assert_eq!(
            call.end.reason.as_deref(),
            Some("analyst triaged the alert")
        );
        assert_eq!(draft.evidence, vec![MemId::new("mem/ep/1")]);
        assert!(call.dropped.is_empty(), "{:?}", call.dropped);
        assert_eq!(
            call.written,
            vec![BeliefEdge {
                relation: "alert-disposition".into(),
                players: vec![(
                    "dispositioned-logic".into(),
                    GraphValue::from("detections/d")
                )],
                attrs: vec![(
                    "detection-verdict".into(),
                    GraphValue::from("false-positive")
                )],
            }]
        );
        assert_eq!(
            draft.text,
            "disposition of detection 'detections/d': false-positive"
        );
        assert_eq!(draft.visibility, Some(Audience::Team));
        assert_eq!(draft.confidence, None);
    }

    #[tokio::test]
    async fn revise_absent_visibility_inherits() {
        let graph = revise_reads("true-positive");
        let edges = RecordingEdges::default();
        revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, None),
        )
        .await
        .expect("revised");
        assert_eq!(
            edges.ended()[0]
                .end
                .successor
                .as_ref()
                .expect("a successor")
                .visibility,
            None
        );
    }

    #[tokio::test]
    async fn revise_to_the_same_verdict_is_allowed() {
        let graph = revise_reads("true-positive");
        let edges = RecordingEdges::default();
        let reply = revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::TruePositive, None),
        )
        .await
        .expect("revised");
        assert_eq!(reply.verdict, DetectionVerdict::TruePositive);
        assert_eq!(
            edges.ended()[0].written[0].attrs,
            vec![(
                "detection-verdict".into(),
                GraphValue::from("true-positive")
            )]
        );
    }

    #[tokio::test]
    async fn revise_missing_is_not_found() {
        let graph = ScriptedReader::new(vec![vec![]]);
        let edges = RecordingEdges::default();
        let err = revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, None),
        )
        .await
        .expect_err("no verdict");
        let message = err.to_string();
        assert!(message.contains("mem/belief/verdict"), "{message}");
        assert!(message.contains("not visible"), "{message}");
        assert_eq!(
            not_found(err),
            ("disposition".to_string(), "mem/belief/verdict".to_string())
        );
        assert!(edges.ended().is_empty());
    }

    #[tokio::test]
    async fn revise_two_edges_is_malformed() {
        let graph = ScriptedReader::new(vec![vec![
            verdict_row("true-positive"),
            verdict_row("false-positive"),
        ]]);
        let edges = RecordingEdges::default();
        match revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, None),
        )
        .await
        .expect_err("two edges")
        {
            DetectError::Malformed(message) => {
                assert!(message.contains("mem/belief/verdict"), "{message}");
                assert!(
                    message.contains("has 2 alert-disposition edges"),
                    "{message}"
                );
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
        assert!(edges.ended().is_empty());
    }

    #[tokio::test]
    async fn revise_refuses_when_the_logic_is_absent() {
        let graph = ScriptedReader::new(vec![vec![verdict_row("true-positive")], vec![]]);
        let edges = RecordingEdges::default();
        let err = revise_disposition(
            &graph,
            &edges,
            &ctx(),
            revise_request(DetectionVerdict::FalsePositive, None),
        )
        .await
        .expect_err("no logic");
        assert_eq!(
            not_found(err),
            ("concept".to_string(), "detections/d".to_string())
        );
        assert!(edges.ended().is_empty());
    }

    fn revise_args() -> Value {
        json!({ "belief_id": "mem/belief/verdict", "verdict": "false-positive",
                "reason": "reviewed" })
    }

    #[test]
    fn revise_disposition_bridge_refuses_an_unknown_argument() {
        let err = decode_detect_args(
            "revise_disposition",
            &with(revise_args(), "reasons", json!("x")),
        )
        .expect_err("refused");
        assert!(err.contains("\"reasons\""), "{err}");
        assert!(
            err.contains("belief_id, verdict, method, evidence, visibility, reason"),
            "{err}"
        );
        decode_detect_args("revise_disposition", &revise_args()).expect("accepted");
        let err = decode_detect_args(
            "revise_disposition",
            &json!({ "belief_id": "b", "verdict": "false-positive" }),
        )
        .expect_err("reason is required");
        assert!(err.contains("'reason'"), "{err}");
        let err = decode_detect_args(
            "revise_disposition",
            &with(revise_args(), "reason", json!(" ")),
        )
        .expect_err("blank reason");
        assert!(err.contains("reason"), "{err}");
        let err = decode_detect_args(
            "revise_disposition",
            &with(revise_args(), "verdict", json!("maybe")),
        )
        .expect_err("unknown verdict");
        assert!(err.contains("unknown verdict"), "{err}");
    }

    #[test]
    fn revise_disposition_bridge_names_no_method_and_inherits_visibility() {
        let DetectCall::ReviseDisposition(req) =
            decode_detect_call("revise_disposition", &revise_args()).expect("decoded")
        else {
            panic!("a revise_disposition call");
        };
        assert_eq!(req.method, None);
        assert_eq!(req.visibility, None);
        assert_eq!(req.verdict, DetectionVerdict::FalsePositive);
        let DetectCall::ReviseDisposition(req) = decode_detect_call(
            "revise_disposition",
            &with(
                with(revise_args(), "method", json!("external-tool")),
                "visibility",
                json!("team"),
            ),
        )
        .expect("decoded") else {
            panic!("a revise_disposition call");
        };
        assert_eq!(req.method, Some(Method::ExternalTool));
        assert_eq!(req.visibility, Some(Audience::Team));
    }

    #[test]
    fn host_imports_list_revise_disposition() {
        use gecko_extension_api::GeckoExtension;
        let names: Vec<String> = crate::CyberGecko::new()
            .host_imports()
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert!(
            names.contains(&"revise_disposition".to_string()),
            "{names:?}"
        );
        assert!(DETECT_FNS.contains(&"revise_disposition"));
    }
}
