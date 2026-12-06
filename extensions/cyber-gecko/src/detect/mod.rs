//! Detection-engineering host imports, backed by the epistemic substrate and the
//! graph (not fabricated).
//!
//! These functions need graph reads and the belief-write path, which the plain
//! synchronous [`GeckoExtension::call_import`] seam cannot supply. They are
//! dispatched instead through [`cyber_extension_callback`], a host bridge wired at
//! run time (parallel to mem's `mem.*` bridge) that captures a read-only
//! [`GraphReader`], a [`BeliefEdgeWriter`] bound to cyber-gecko's declared belief
//! edges, and the host-minted [`RunContext`]. Every write is a belief committed
//! atomically with its edges; the bridge holds no raw graph write path.
//!
//! The same functions are a typed API for a host that calls them directly: each
//! takes a request checked before any I/O ([`ClaimRequest`], [`DispositionRequest`],
//! [`PrecisionRequest`]) and returns a serde report or a [`DetectError`]. The bridge
//! parses a playbook's JSON into those requests and returns the reports as JSON.
//!
//! - `claim` asserts a detection belief with a `technique-detection` edge to its
//!   logic and technique. A claim on a retired technique is refused, naming the
//!   live end of its `revoked-by` chain when it has one.
//! - `disposition` records an analyst verdict as a belief with an
//!   `alert-disposition` edge carrying the verdict, so `precision` can count it.
//! - `coverage_gaps` runs the persisted `undetected-techniques($now)` TypeDB function,
//!   which skips retired, revoked and deprecated techniques. Each listed technique
//!   carries its live `tactics`, and one with live sub-techniques carries
//!   `sub_techniques`: how many are claimed, of how many. `by_tactic` gives each
//!   live tactic's live technique count, its gap count and its gaps.
//! - `blinded` checks each claim holding now against ATT&CK's detection model and the
//!   synced sensor files. A claim's technique has detection strategies, each carried
//!   out by one analytic per platform, and an analytic reads log sources for the data
//!   components its requirements name. On each platform a sensor file declares,
//!   `claim-platforms($now)` marks the claim *covered* when the technique's live
//!   analytic there can run (it has a requirement, and a live sensor on that
//!   platform collects each requirement's log source or covers its component as a
//!   fallback), *blind* when it cannot, and *unassessed* when ATT&CK gives no live
//!   analytic there or the technique itself is retired, revoked or deprecated. The
//!   report lists each claim with a blind or unassessed platform, what each blind
//!   analytic lacks (`analytic-gaps`, grouped by log source), and the sensors'
//!   fallback components that match no live data component. A claim on a retired
//!   technique also carries its `retired_technique` id and `replaced_by`, the
//!   attack-id of its live replacement or null. A graph with no sensor
//!   file or no detection strategies is an error, never an empty report.
//! - `recommend_sources` turns the blind claims into an ordered list of ATT&CK log
//!   sources to add. Each step adds one analytic's remaining missing log sources on
//!   one platform, chosen greedily for the most (claim, platform) pairs unblinded per
//!   new source. Claims no log source can fix are listed with a reason:
//!   `no-requirements` when every live analytic there names no live log source, and
//!   `no-analytic` when the platform is unassessed. It errors on the same graphs as
//!   `blinded`.
//! - `precision` counts dispositions in a time window and computes true-positive
//!   precision host-side.
//!
//! [`GeckoExtension::call_import`]: gecko_extension_api::GeckoExtension::call_import

mod error;
mod recommend;
mod report;
mod request;
#[allow(dead_code)]
mod telemetry;
#[cfg(test)]
mod testing;

pub use error::DetectError;
pub use report::*;
pub use request::{
    ClaimRequest, DetectionVerdict, DispositionRequest, MAX_WINDOW_SECONDS, PrecisionRequest,
    PrecisionWindow,
};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use gecko_extension_api::{
    BeliefDraft, BeliefEdge, BeliefEdgeWriter, DerivationMethod, ExtensionCallback, GraphReader,
    GraphValue, MemId, RunContext, Visibility,
};
use serde_json::Value;

const CYBER_EXT: &str = "cyber-gecko";
const DETECT_FNS: [&str; 6] = [
    "claim",
    "disposition",
    "coverage_gaps",
    "blinded",
    "recommend_sources",
    "precision",
];

/// Wraps `base` so cyber-gecko's detect host imports reach the read-only `graph`
/// and the belief-edge writer `edges`. Every other extension call falls through to
/// `base`.
///
/// This is the sync→async seam: the sandbox host-call bridge is synchronous but
/// the graph and writer are async, so each detect call is driven to completion on
/// the ambient multi-thread runtime via `block_in_place` + `block_on` (the same
/// mechanism the mem bridge uses; requires the multi-thread runtime the binary
/// and sandbox already run on).
pub fn cyber_extension_callback(
    graph: Arc<dyn GraphReader>,
    edges: Arc<dyn BeliefEdgeWriter>,
    ctx: RunContext,
    base: ExtensionCallback,
) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    Arc::new(move |ext_name: &str, func_name: &str, args: Value| {
        if ext_name == CYBER_EXT && DETECT_FNS.contains(&func_name) {
            let graph = graph.clone();
            let edges = edges.clone();
            let ctx = ctx.clone();
            let func = func_name.to_string();
            return tokio::task::block_in_place(|| {
                handle.block_on(dispatch(graph.as_ref(), edges.as_ref(), &ctx, &func, args))
            });
        }
        base(ext_name, func_name, args)
    })
}

/// Parses a sandbox call's JSON `args`, runs the detect function `func`, and
/// returns its report as JSON or its failure as the message a playbook sees.
async fn dispatch(
    graph: &dyn GraphReader,
    edges: &dyn BeliefEdgeWriter,
    ctx: &RunContext,
    func: &str,
    args: Value,
) -> Result<Value, String> {
    let now = ctx.occurred_at;
    match func {
        "claim" => {
            let reply = claim(graph, edges, ctx, claim_request(&args)?).await;
            to_json(reply)
        }
        "disposition" => {
            let reply = disposition(graph, edges, ctx, disposition_request(&args)?).await;
            to_json(reply)
        }
        "coverage_gaps" => to_json(coverage_gaps(graph, now).await),
        "blinded" => to_json(blinded(graph, now).await),
        "recommend_sources" => to_json(recommend_sources(graph, now).await),
        "precision" => to_json(precision(graph, now, precision_request(&args)?).await),
        other => Err(format!("unknown detect function {other:?}")),
    }
}

/// A report as the JSON a playbook reads, or its failure's message.
fn to_json<T: serde::Serialize>(result: Result<T, DetectError>) -> Result<Value, String> {
    let report = result.map_err(|e| e.to_string())?;
    serde_json::to_value(report).map_err(|e| format!("serializing a detect report: {e}"))
}

/// `claim`'s sandbox arguments; `method` is required.
fn claim_request(args: &Value) -> Result<ClaimRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    let technique_id = req_id(args, "technique_id")?;
    let method_str = req_str(args, "method")?;
    let method = DerivationMethod::from_str(&method_str)
        .ok_or_else(|| format!("unknown detection method {method_str:?}"))?;
    let confidence = req_f64(args, "confidence")?;
    // The confidence is judged before the evidence is read, as the arguments are
    // documented; `ClaimRequest::new` applies the same rule again.
    if let Some(refusal) =
        gecko_extension_api::validation::confidence_refusal(Some(confidence), Some(method))
    {
        return Err(refusal);
    }
    ClaimRequest::new(
        logic_id,
        technique_id,
        method,
        confidence,
        mem_ids(args, "evidence")?,
        opt_visibility(args)?,
    )
    .map_err(|e| e.to_string())
}

/// `disposition`'s sandbox arguments. Without a `method` the verdict is a human
/// assertion: a playbook records the verdict of the operator who chose to run it.
fn disposition_request(args: &Value) -> Result<DispositionRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    let raw_verdict = req_str(args, "verdict")?;
    let verdict = DetectionVerdict::from_str(&raw_verdict).ok_or_else(|| {
        let names: Vec<&str> = DetectionVerdict::ALL.iter().map(|v| v.as_str()).collect();
        format!("unknown verdict {raw_verdict:?}; expected one of {names:?}")
    })?;
    // Alert references, if supplied, back the disposition belief.
    DispositionRequest::new(
        logic_id,
        verdict,
        opt_method(args)?.unwrap_or(DerivationMethod::HumanAssertion),
        mem_ids(args, "evidence")?,
        opt_visibility(args)?,
    )
    .map_err(|e| e.to_string())
}

/// The optional `method` argument: absent or `null` is `None`; anything but a known
/// method's name is refused.
fn opt_method(args: &Value) -> Result<Option<DerivationMethod>, String> {
    let Some(value) = args.get("method").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .and_then(DerivationMethod::from_str)
        .map(Some)
        .ok_or_else(|| {
            let names: Vec<&str> = DerivationMethod::ALL.iter().map(|m| m.as_str()).collect();
            format!(
                "argument 'method' must be one of {names:?}, got {}",
                gecko_extension_api::shown(value)
            )
        })
}

/// The optional `visibility` argument: absent or `null` is private; anything but a
/// visibility's name is refused.
fn opt_visibility(args: &Value) -> Result<Visibility, String> {
    let Some(value) = args.get("visibility").filter(|v| !v.is_null()) else {
        return Ok(Visibility::Private);
    };
    value
        .as_str()
        .and_then(Visibility::from_str)
        .ok_or_else(|| {
            let names: Vec<&str> = Visibility::ALL.iter().map(|v| v.as_str()).collect();
            format!(
                "argument 'visibility' must be one of {names:?}, got {}",
                gecko_extension_api::shown(value)
            )
        })
}

/// `precision`'s sandbox arguments; `logic_id` is checked before `window`.
fn precision_request(args: &Value) -> Result<PrecisionRequest, String> {
    let logic_id = req_id(args, "logic_id")?;
    PrecisionRequest::new(logic_id, window_arg(args)?).map_err(|e| e.to_string())
}

/// Asserts "logic detects technique" as a belief committed with its
/// `technique-detection` edge. Refuses (never fabricates) when the logic or the
/// technique is absent from the graph, or the technique is retired.
pub async fn claim(
    graph: &dyn GraphReader,
    edges: &dyn BeliefEdgeWriter,
    ctx: &RunContext,
    req: ClaimRequest,
) -> Result<ClaimReply, DetectError> {
    let ClaimRequest {
        logic_id,
        technique_id,
        method,
        confidence,
        evidence,
        visibility,
    } = req;
    ensure_logic_and_technique(graph, &logic_id, &technique_id).await?;

    let belief = BeliefDraft {
        text: format!(
            "detection '{logic_id}' detects technique '{technique_id}' (confidence {confidence})"
        ),
        owner: ctx.actor.clone(),
        visibility,
        confidence: Some(confidence),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    };
    // The belief plays detection-claim; logic and technique are matched by key.
    let edge = BeliefEdge {
        relation: "technique-detection".into(),
        players: vec![
            (
                "detecting-logic".into(),
                GraphValue::from(logic_id.as_str()),
            ),
            (
                "detected-technique".into(),
                GraphValue::from(technique_id.as_str()),
            ),
        ],
        attrs: vec![],
    };
    let belief_id = edges
        .assert_belief_with_edges(ctx, belief, &evidence, method, &[edge])
        .await?;
    Ok(ClaimReply {
        belief_id: belief_id.0,
        logic_id,
        technique_id,
    })
}

/// Records a verdict on a detection as a belief committed with its
/// `alert-disposition` edge carrying the verdict. Refuses when the logic is absent.
pub async fn disposition(
    graph: &dyn GraphReader,
    edges: &dyn BeliefEdgeWriter,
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
    ensure_concept(graph, &logic_id).await?;

    let belief = BeliefDraft {
        text: format!(
            "disposition of detection '{logic_id}': {}",
            verdict.as_str()
        ),
        owner: ctx.actor.clone(),
        visibility,
        confidence: None,
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    };
    // The belief plays disposition-belief; the logic is matched by key.
    let edge = BeliefEdge {
        relation: "alert-disposition".into(),
        players: vec![(
            "dispositioned-logic".into(),
            GraphValue::from(logic_id.as_str()),
        )],
        attrs: vec![(
            "detection-verdict".into(),
            GraphValue::from(verdict.as_str()),
        )],
    };
    let belief_id = edges
        .assert_belief_with_edges(ctx, belief, &evidence, method, &[edge])
        .await?;
    Ok(DispositionReply {
        belief_id: belief_id.0,
        logic_id,
        verdict,
    })
}

/// Live techniques with no detection claim holding now (the
/// `undetected-techniques($now)` TypeDB function), each with the ATT&CK ids of its
/// live tactics. A technique with live sub-techniques also carries how many of
/// them have a claim holding now. `by_tactic` gives each live tactic's count of live
/// techniques, how many of them are gaps, and those gaps.
pub async fn coverage_gaps(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<CoverageGaps, DetectError> {
    let rows = graph
        .read(
            "given $now: datetime; \
             match let $t in undetected-techniques($now); \
             fetch { \"concept_id\": $t.concept-id, \"attack_id\": $t.attack-id };",
            &["now".into()],
            &[GraphValue::Datetime(now)],
        )
        .await?;

    // Gap technique concept id -> its ATT&CK id. A live sub-technique is claimed
    // exactly when it is not in the gap list, which applies the same liveness.
    let gap_ids: BTreeMap<String, Option<String>> = rows
        .iter()
        .map(|row| Ok((field(row, "concept_id")?, opt_str(row, "attack_id"))))
        .collect::<Result<_, DetectError>>()?;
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

/// The pattern that skips `$var` when it has `retired-at`, `revoked true` or
/// `deprecated true`. `var` is a variable name from this module, never a value.
fn live(var: &str) -> String {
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
fn field(row: &Value, name: &str) -> Result<String, DetectError> {
    row_str(row, name).map_err(DetectError::Malformed)
}

/// `row`'s string `field`, or `None` when it is absent or not a string.
fn opt_str(row: &Value, name: &str) -> Option<String> {
    row.get(name).and_then(Value::as_str).map(str::to_string)
}

/// Runs `query` with the string parameters `names` bound to `values`.
async fn read(
    graph: &dyn GraphReader,
    query: &str,
    names: &[&str],
    values: &[&str],
) -> Result<Vec<Value>, DetectError> {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let values: Vec<GraphValue> = values.iter().map(|v| GraphValue::from(*v)).collect();
    Ok(graph.read(query, &names, &values).await?)
}

/// Runs `query` once over every row of `rows`, binding the string parameters
/// `names` to each row's values.
async fn read_rows(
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

/// What `claim-platforms($now)` says of one claim: the technique's attack-id, if it
/// still has one, its retired attack-id, if it is retired, and every status per
/// declared platform.
#[derive(Debug, Default)]
struct ClaimStatuses {
    technique: Option<String>,
    retired: Option<String>,
    platforms: BTreeMap<String, BTreeSet<String>>,
}

/// A (technique concept id, platform) pair `claim-platforms($now)` called blind.
type Pair = (String, String);

/// Every (technique, platform) pair some claim is blind on and not covered on.
fn blind_pairs(claims: &BTreeMap<ClaimKey, ClaimStatuses>) -> BTreeSet<Pair> {
    claims
        .iter()
        .flat_map(|(key, statuses)| {
            statuses
                .platforms
                .iter()
                .filter(|(_, status)| status.contains("blind") && !status.contains("covered"))
                .map(|(platform, _)| (key.technique_concept_id.clone(), platform.clone()))
        })
        .collect()
}

/// The readings gathered for the blind `platform`, empty when none were read,
/// which the builders report as a changed graph. A pair that was never gathered
/// is an internal error: every pair a caller asks for is seeded.
fn readings_for<'a>(
    readings: &'a BTreeMap<Pair, Vec<Reading>>,
    technique_concept_id: &str,
    platform: &str,
) -> Result<&'a [Reading], String> {
    readings
        .get(&(technique_concept_id.to_string(), platform.to_string()))
        .map(Vec::as_slice)
        .ok_or_else(|| {
            format!(
                "internal: readings were not gathered for technique '{technique_concept_id}', platform '{platform}'"
            )
        })
}

/// For each detection claim holding now with a declared platform it is blind on or
/// cannot assess: the blind platforms with what each lacks, and the unassessed
/// platforms. Errors on a graph it cannot judge: one with no sensor file, or with
/// no current ATT&CK detection data.
pub async fn blinded(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Blinded, DetectError> {
    require_judgeable(graph).await?;
    let claims = claim_statuses(graph, now).await?;
    let readings = analytic_readings(graph, &blind_pairs(&claims)).await?;
    let retired: BTreeSet<String> = claims
        .iter()
        .filter(|(_, statuses)| statuses.retired.is_some())
        .map(|(key, _)| key.technique_concept_id.clone())
        .collect();
    let replacements = if retired.is_empty() {
        BTreeMap::new()
    } else {
        live_replacements(graph, &retired, "cyber-object").await?
    };

    let mut detections = Vec::new();
    for (key, statuses) in &claims {
        let mut blind_platforms = Vec::new();
        let mut unassessed = Vec::new();
        for (platform, status) in &statuses.platforms {
            // A platform with an analytic that can run is not blind, whatever
            // another analytic there lacks.
            if status.contains("covered") {
                continue;
            }
            if status.contains("blind") {
                let gathered = readings_for(&readings, &key.technique_concept_id, platform)
                    .map_err(DetectError::Internal)?;
                blind_platforms.extend(blind_analytics(platform, gathered)?);
            } else {
                unassessed.push(platform.clone());
            }
        }
        if blind_platforms.is_empty() && unassessed.is_empty() {
            continue;
        }
        detections.push(BlindedDetection {
            concept_id: key.concept_id.clone(),
            technique: statuses.technique.clone(),
            technique_concept_id: key.technique_concept_id.clone(),
            blind_platforms,
            unassessed_platforms: unassessed,
            // Only a retired technique's row names its retired id and replacement.
            retired: statuses.retired.as_ref().map(|retired| RetiredTechnique {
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
    let strategies = read(
        graph,
        "match strategy-detects (strategy: $s, technique: $t); limit 1; \
         fetch { \"id\": $s.concept-id };",
        &[],
        &[],
    )
    .await?;
    if strategies.is_empty() {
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

/// The `claim-platforms($now)` statuses of every claim holding now, grouped by claim
/// and by declared platform.
async fn claim_statuses(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<BTreeMap<ClaimKey, ClaimStatuses>, DetectError> {
    let rows = graph
        .read(
            "given $now: datetime; \
             match let $d, $t, $p, $s in claim-platforms($now); \
             fetch { \"concept_id\": $d.concept-id, \"technique_concept_id\": $t.concept-id, \
                     \"technique\": $t.attack-id, \"retired\": $t.retired-attack-id, \
                     \"platform\": $p, \"status\": $s };",
            &["now".into()],
            &[GraphValue::Datetime(now)],
        )
        .await?;
    let mut claims: BTreeMap<ClaimKey, ClaimStatuses> = BTreeMap::new();
    for row in &rows {
        let key = ClaimKey {
            concept_id: field(row, "concept_id")?,
            technique_concept_id: field(row, "technique_concept_id")?,
        };
        let entry = claims.entry(key).or_default();
        if let Some(t) = row.get("technique").and_then(Value::as_str) {
            entry.technique = Some(t.to_string());
        }
        if let Some(r) = row.get("retired").and_then(Value::as_str) {
            entry.retired = Some(r.to_string());
        }
        entry
            .platforms
            .entry(field(row, "platform")?)
            .or_default()
            .insert(field(row, "status")?);
    }
    Ok(claims)
}

/// One `analytic-gaps` row of an analytic on a platform: an uncovered requirement.
#[derive(Debug, Clone)]
struct GapRow {
    /// The log source's spelling.
    name: String,
    /// The log source's matching key.
    key: String,
    /// The log source's channels.
    channels: Vec<String>,
    /// The trimmed title of the data component it serves, if it has one.
    component: Option<String>,
}

/// One live analytic of a technique on a platform `claim-platforms($now)` called blind.
#[derive(Debug, Clone)]
struct Reading {
    /// The analytic's attack-id, if it has one.
    analytic: Option<String>,
    /// The analytic's concept id.
    concept_id: String,
    /// Whether the analytic has a requirement on a live data component.
    has_requirements: bool,
    /// Its `analytic-gaps` on the platform, read only when it has requirements.
    gaps: Vec<GapRow>,
}

/// The live analytics of every pair in `pairs`, each with its requirements and its
/// gaps on the pair's platform, in three reads. Every requested pair is in the map,
/// with no readings when its analytics were not found.
async fn analytic_readings(
    graph: &dyn GraphReader,
    pairs: &BTreeSet<Pair>,
) -> Result<BTreeMap<Pair, Vec<Reading>>, DetectError> {
    let pair_rows: Vec<Vec<&str>> = pairs
        .iter()
        .map(|(technique, platform)| vec![technique.as_str(), platform.as_str()])
        .collect();
    let analytics = read_rows(
        graph,
        &format!(
            "given $tid: string, $plat: string; \
             match $t isa attack-pattern, has concept-id $tc; $tc == $tid; \
                   strategy-detects (strategy: $st, technique: $t); {} \
                   strategy-analytic (strategy: $st, analytic: $a); {} \
                   $a has platform $ap; $ap == $plat; $a has concept-id $ac; \
             fetch {{ \"technique\": $tc, \"platform\": $ap, \
                     \"analytic_concept_id\": $ac, \"analytic\": $a.attack-id }};",
            live("st"),
            live("a")
        ),
        &["tid", "plat"],
        &pair_rows,
    )
    .await?;
    let mut readings =
        readings_from_analytics(pairs, &analytics).map_err(DetectError::Malformed)?;

    let analytic_ids: BTreeSet<String> = readings
        .values()
        .flatten()
        .map(|r| r.concept_id.clone())
        .collect();
    let id_rows: Vec<Vec<&str>> = analytic_ids.iter().map(|id| vec![id.as_str()]).collect();
    let requirements = read_rows(
        graph,
        &format!(
            "given $aid: string; \
             match $a isa analytic, has concept-id $ac; $ac == $aid; \
                   $r isa analytic-requirement, links (analytic: $a, component: $c); {} \
             select $ac; distinct; \
             fetch {{ \"analytic_concept_id\": $ac }};",
            live("c")
        ),
        &["aid"],
        &id_rows,
    )
    .await?;
    mark_requirements(&mut readings, &requirements).map_err(DetectError::Malformed)?;

    let gapped: BTreeSet<(String, String)> = readings
        .iter()
        .flat_map(|((_, platform), rs)| {
            rs.iter()
                .filter(|r| r.has_requirements)
                .map(|r| (r.concept_id.clone(), platform.clone()))
        })
        .collect();
    let gapped_rows: Vec<Vec<&str>> = gapped
        .iter()
        .map(|(id, platform)| vec![id.as_str(), platform.as_str()])
        .collect();
    let gaps = read_rows(
        graph,
        "given $aid: string, $plat: string; \
         match $a isa analytic, has concept-id $ac; $ac == $aid; \
               $a has platform $ap; $ap == $plat; \
               let $r in analytic-gaps($a, $plat); \
               $r links (component: $c); \
         fetch { \"analytic_concept_id\": $ac, \"platform\": $ap, \
                 \"name\": $r.log-source-name, \"key\": $r.log-source-key, \
                 \"channels\": [ $r.log-source-channel ], \"component\": $c.title };",
        &["aid", "plat"],
        &gapped_rows,
    )
    .await?;
    attach_gaps(&mut readings, &gaps).map_err(DetectError::Malformed)?;
    Ok(readings)
}

/// The analytic `rows` of the batched read keyed by their (technique, platform),
/// seeded with every pair in `pairs`. Each pair's analytics are sorted by attack-id,
/// or by concept id for one with no attack-id; of two with one attack-id, the
/// smaller concept id is kept.
fn readings_from_analytics(
    pairs: &BTreeSet<Pair>,
    rows: &[Value],
) -> Result<BTreeMap<Pair, Vec<Reading>>, String> {
    let mut by_pair: BTreeMap<Pair, BTreeMap<String, (Option<String>, String)>> = pairs
        .iter()
        .map(|pair| (pair.clone(), BTreeMap::new()))
        .collect();
    for row in rows {
        let pair = (row_str(row, "technique")?, row_str(row, "platform")?);
        let analytics = by_pair
            .get_mut(&pair)
            .ok_or_else(|| format!("an analytic row matched no requested pair: {row}"))?;
        let concept_id = row_str(row, "analytic_concept_id")?;
        let attack_id = opt_str(row, "analytic");
        let sort_key = attack_id.clone().unwrap_or_else(|| concept_id.clone());
        match analytics.get(&sort_key) {
            Some((_, kept)) if *kept <= concept_id => {}
            _ => {
                analytics.insert(sort_key, (attack_id, concept_id));
            }
        }
    }
    Ok(by_pair
        .into_iter()
        .map(|(pair, analytics)| {
            let readings = analytics
                .into_values()
                .map(|(analytic, concept_id)| Reading {
                    analytic,
                    concept_id,
                    has_requirements: false,
                    gaps: Vec::new(),
                })
                .collect();
            (pair, readings)
        })
        .collect())
}

/// Marks each reading whose analytic appears in the requirement `rows`.
fn mark_requirements(
    readings: &mut BTreeMap<Pair, Vec<Reading>>,
    rows: &[Value],
) -> Result<(), String> {
    let with_requirements: BTreeSet<String> = rows
        .iter()
        .map(|row| row_str(row, "analytic_concept_id"))
        .collect::<Result<_, _>>()?;
    for reading in readings.values_mut().flatten() {
        reading.has_requirements = with_requirements.contains(&reading.concept_id);
    }
    Ok(())
}

/// Gives each reading with requirements the gap `rows` of its analytic on its
/// pair's platform.
fn attach_gaps(readings: &mut BTreeMap<Pair, Vec<Reading>>, rows: &[Value]) -> Result<(), String> {
    let mut by_analytic: BTreeMap<(String, String), Vec<GapRow>> = BTreeMap::new();
    for row in rows {
        let channels = row
            .get("channels")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("a gap row has no channel list: {row}"))?
            .iter()
            .map(|c| {
                c.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("a gap row has a non-string channel: {row}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        by_analytic
            .entry((
                row_str(row, "analytic_concept_id")?,
                row_str(row, "platform")?,
            ))
            .or_default()
            .push(GapRow {
                name: row_str(row, "name")?,
                key: row_str(row, "key")?,
                channels,
                component: row
                    .get("component")
                    .and_then(Value::as_str)
                    .map(|c| c.trim().to_string()),
            });
    }
    for ((_, platform), rs) in readings.iter_mut() {
        for reading in rs.iter_mut().filter(|r| r.has_requirements) {
            if let Some(gaps) = by_analytic.get(&(reading.concept_id.clone(), platform.clone())) {
                reading.gaps = gaps.clone();
            }
        }
    }
    Ok(())
}

/// The `blind_platforms` entries for `platform` from its analytics' `readings`:
/// one per live analytic there that cannot run, sorted by analytic.
fn blind_analytics(
    platform: &str,
    readings: &[Reading],
) -> Result<Vec<BlindAnalytic>, DetectError> {
    let analytics = readings
        .iter()
        .map(|r| {
            Ok(AnalyticReading {
                analytic: r.analytic.clone(),
                has_requirements: r.has_requirements,
                missing: missing_log_sources(r)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()
        .map_err(DetectError::Malformed)?;
    blind_platform_entries(platform, analytics).map_err(DetectError::GraphChanged)
}

/// The error for a platform `claim-platforms($now)` called blind whose analytics no
/// longer read as blind: a sync landed between the reads.
fn graph_changed(platform: &str) -> String {
    format!(
        "the graph changed during the check: platform '{platform}' was blind but its \
         analytics no longer read as blind; retry"
    )
}

/// What the reads after `claim-platforms($now)` found for one live analytic on a
/// platform it called blind.
#[derive(Debug, Clone)]
struct AnalyticReading {
    /// The analytic's attack-id, if it has one.
    analytic: Option<String>,
    /// Whether the analytic has a requirement on a live data component.
    has_requirements: bool,
    /// Its uncovered requirements, grouped by log source.
    missing: Vec<MissingLogSource>,
}

/// The `blind_platforms` entries for `platform`, which `claim-platforms($now)` called
/// blind and not covered, so every live analytic there cannot run. A reader that
/// gives each read its own snapshot (the sandbox's per-read store) can see a sync
/// land between them: finding no analytic, or one that can run, is then an error
/// rather than a dropped platform.
fn blind_platform_entries(
    platform: &str,
    readings: Vec<AnalyticReading>,
) -> Result<Vec<BlindAnalytic>, String> {
    let changed = || graph_changed(platform);
    if readings.is_empty() {
        return Err(changed());
    }
    let mut out = Vec::new();
    for r in readings {
        if r.has_requirements && r.missing.is_empty() {
            return Err(changed());
        }
        out.push(BlindAnalytic {
            platform: platform.to_string(),
            analytic: r.analytic,
            no_log_sources: !r.has_requirements,
            missing: r.missing,
        });
    }
    Ok(out)
}

/// The greedy list of log sources to add, per declared platform, that lets the most
/// claims holding now run their analytics, and the blind or unassessed claims no log
/// source can fix. Errors on a graph `blinded` cannot judge.
pub async fn recommend_sources(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SourceRecommendation, DetectError> {
    require_judgeable(graph).await?;
    let claims = claim_statuses(graph, now).await?;
    let readings = analytic_readings(graph, &blind_pairs(&claims)).await?;

    // (platform, log-source key) → (smallest spelling, every channel).
    let mut sources: BTreeMap<(String, String), (String, BTreeSet<String>)> = BTreeMap::new();
    let mut claim_refs = Vec::new();
    let mut pairs = Vec::new();
    let mut unfixable = Vec::new();
    for (key, statuses) in &claims {
        let claim_ref = ClaimRef {
            concept_id: key.concept_id.clone(),
            technique: statuses.technique.clone(),
            technique_concept_id: key.technique_concept_id.clone(),
        };
        let unfixable_entry = |platform: &str, reason| UnfixableClaim {
            claim: claim_ref.clone(),
            platform: platform.to_string(),
            reason,
        };
        let claim = claim_refs.len();
        for (platform, status) in &statuses.platforms {
            if status.contains("covered") {
                continue;
            }
            if !status.contains("blind") {
                unfixable.push(unfixable_entry(platform, UnfixableReason::NoAnalytic));
                continue;
            }
            let gathered = readings_for(&readings, &key.technique_concept_id, platform)
                .map_err(DetectError::Internal)?;
            let analytics = blind_gap_sets(platform, gathered, &mut sources)
                .map_err(DetectError::GraphChanged)?;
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

/// The missing log-source keys on `platform` of each analytic in `readings` that has
/// a requirement, recording each key's spelling and channels in `sources`. Errors
/// when `claim-platforms($now)` called the platform blind but the analytics no longer
/// read as blind.
fn blind_gap_sets(
    platform: &str,
    readings: &[Reading],
    sources: &mut BTreeMap<(String, String), (String, BTreeSet<String>)>,
) -> Result<Vec<BTreeSet<String>>, String> {
    let mut gap_readings = Vec::new();
    for reading in readings {
        let mut keys = BTreeSet::new();
        for gap in &reading.gaps {
            let (display, all_channels) = sources
                .entry((platform.to_string(), gap.key.clone()))
                .or_insert_with(|| (gap.name.clone(), BTreeSet::new()));
            if gap.name < *display {
                *display = gap.name.clone();
            }
            all_channels.extend(gap.channels.iter().cloned());
            keys.insert(gap.key.clone());
        }
        gap_readings.push(GapReading {
            has_requirements: reading.has_requirements,
            keys,
        });
    }
    gap_sets(platform, gap_readings)
}

/// What the reads after `claim-platforms($now)` found for one live analytic on a
/// platform it called blind, for `recommend_sources`.
#[derive(Debug, Clone)]
struct GapReading {
    /// Whether the analytic has a requirement on a live data component.
    has_requirements: bool,
    /// Its missing log-source keys on the platform.
    keys: BTreeSet<String>,
}

/// The planner's gap sets for `platform` from its analytics' `readings`: one per
/// analytic that has a requirement, and none for one that names no live log source.
/// Finding no analytic, or one with a requirement and no gap, means a sync landed
/// between the reads, and is an error.
fn gap_sets(platform: &str, readings: Vec<GapReading>) -> Result<Vec<BTreeSet<String>>, String> {
    if readings.is_empty() {
        return Err(graph_changed(platform));
    }
    let mut sets = Vec::new();
    for r in readings {
        if !r.has_requirements {
            continue;
        }
        if r.keys.is_empty() {
            return Err(graph_changed(platform));
        }
        sets.push(r.keys);
    }
    Ok(sets)
}

/// The gaps of the analytic `reading`, grouped by log-source key: each key's
/// smallest trimmed spelling and the sorted names of the data components it would
/// serve, sorted by spelling.
fn missing_log_sources(reading: &Reading) -> Result<Vec<MissingLogSource>, String> {
    let mut groups: BTreeMap<&str, (&str, BTreeSet<&str>)> = BTreeMap::new();
    for gap in &reading.gaps {
        let component = gap.component.as_deref().ok_or_else(|| {
            format!(
                "a gap's data component has no name: analytic '{}', log source '{}'",
                reading.concept_id, gap.name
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
/// host-side from the dispositions recorded against it that hold at the run's
/// `occurred_at` and whose holding interval started inside the window.
pub async fn precision(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
    req: PrecisionRequest,
) -> Result<Precision, DetectError> {
    let PrecisionRequest { logic_id, window } = req;
    let window = window.seconds();
    let cutoff = window_cutoff(now, window)?;

    let rows = graph
        .read(
            "given $l: string, $cut: datetime, $now: datetime; \
             match $lc isa concept, has concept-id $lcid; $lcid == $l; \
                   $d isa alert-disposition, \
                     links (dispositioned-logic: $lc, disposition-belief: $bel), \
                     has detection-verdict $v; \
                   true == holds-at($bel, $now); \
                   let $t in held-since($bel, $now); $t >= $cut; \
             fetch { \"verdict\": $v };",
            &["l".into(), "cut".into(), "now".into()],
            &[
                GraphValue::from(logic_id.as_str()),
                GraphValue::Datetime(cutoff),
                GraphValue::Datetime(now),
            ],
        )
        .await?;

    let mut true_positives = 0u64;
    let mut false_positives = 0u64;
    for row in &rows {
        match row.get("verdict").and_then(Value::as_str) {
            Some("true-positive") => true_positives += 1,
            Some("false-positive") => false_positives += 1,
            // benign-true is neither a true nor a false positive; excluded.
            _ => {}
        }
    }

    Ok(Precision {
        logic_id,
        window_seconds: window,
        true_positives,
        false_positives,
        precision: precision_ratio(true_positives, false_positives),
    })
}

/// Precision = TP / (TP + FP); `None` when there are no positives to score.
fn precision_ratio(true_positives: u64, false_positives: u64) -> Option<f64> {
    let denom = true_positives + false_positives;
    (denom > 0).then(|| true_positives as f64 / denom as f64)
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

fn req_f64(args: &Value, field: &str) -> Result<f64, String> {
    args.get(field)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("missing required numeric argument '{field}'"))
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
    if replacements.is_empty() {
        return format!(
            "technique '{technique_id}' is deprecated (or revoked) with no replacement"
        );
    }
    let names: Vec<String> = replacements.iter().map(|r| format!("'{r}'")).collect();
    format!(
        "technique '{technique_id}' is revoked; ATT&CK replaces it with {}; claim that technique instead",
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

/// The attack-id of the live replacement of each concept in `starts` that has one,
/// keyed by the start's concept id. A replacement is the end of the start's
/// `revoked-by` chain when that end is a live `kind` (a fixed schema label) and
/// carries an attack-id.
async fn live_replacements(
    graph: &dyn GraphReader,
    starts: &BTreeSet<String>,
    kind: &str,
) -> Result<BTreeMap<String, String>, DetectError> {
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
            live_ends
                .get(&end)
                .map(|attack_id| (start.clone(), attack_id.clone()))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::ScriptedReader;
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
        assert_eq!(opt_visibility(&json!({})), Ok(Visibility::Private));
        assert_eq!(
            opt_visibility(&json!({ "visibility": null })),
            Ok(Visibility::Private)
        );
        assert_eq!(
            opt_visibility(&json!({ "visibility": "team" })),
            Ok(Visibility::Team)
        );
        let req = claim_request(&json!({
            "logic_id": "d", "technique_id": "T1", "method": "external-tool",
            "confidence": 0.5, "visibility": "shared",
        }))
        .expect("a claim");
        assert_eq!(req.visibility, Visibility::Shared);
        let req = disposition_request(&json!({
            "logic_id": "d", "verdict": "true-positive", "visibility": "team",
        }))
        .expect("a verdict");
        assert_eq!(req.visibility, Visibility::Team);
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
            .expect_err("no method");
        assert!(err.contains("'method'"), "{err}");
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
    fn disposition_defaults_to_human_assertion() {
        for args in [
            json!({ "logic_id": "d", "verdict": "true-positive" }),
            json!({ "logic_id": "d", "verdict": "true-positive", "method": null }),
        ] {
            let req = disposition_request(&args).expect("valid");
            assert_eq!(req.method, DerivationMethod::HumanAssertion);
        }
    }

    #[test]
    fn disposition_takes_an_explicit_method() {
        let req = disposition_request(
            &json!({ "logic_id": "d", "verdict": "true-positive", "method": "llm-synthesis" }),
        )
        .expect("valid");
        assert_eq!(req.method, DerivationMethod::LlmSynthesis);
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
    fn analytics_json(platform: &str, readings: &[Reading]) -> Result<Vec<Value>, String> {
        blind_analytics(platform, readings)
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

    fn gap(has_requirements: bool, keys: &[&str]) -> GapReading {
        GapReading {
            has_requirements,
            keys: keys.iter().map(|k| k.to_string()).collect(),
        }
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

    #[test]
    fn readings_for_an_ungathered_pair_is_an_internal_error() {
        let readings = BTreeMap::new();
        let err = readings_for(&readings, "techniques/t1", "Windows").unwrap_err();
        assert_eq!(
            err,
            "internal: readings were not gathered for technique 'techniques/t1', platform 'Windows'"
        );
        let mut seeded = BTreeMap::new();
        seeded.insert(("techniques/t1".to_string(), "Windows".to_string()), vec![]);
        assert!(
            readings_for(&seeded, "techniques/t1", "Windows")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn gap_sets_with_no_analytic_is_graph_changed() {
        assert_eq!(gap_sets("Windows", vec![]), Err(graph_changed("Windows")));
    }

    #[test]
    fn gap_sets_with_a_covered_analytic_is_graph_changed() {
        assert_eq!(
            gap_sets("Windows", vec![gap(true, &["a"]), gap(true, &[])]),
            Err(graph_changed("Windows"))
        );
    }

    #[test]
    fn gap_sets_skip_a_zero_requirement_analytic_beside_a_gapped_one() {
        let expected: BTreeSet<String> = ["a", "b"].iter().map(|k| k.to_string()).collect();
        assert_eq!(
            gap_sets("Windows", vec![gap(false, &[]), gap(true, &["a", "b"])]),
            Ok(vec![expected])
        );
    }

    #[test]
    fn gap_sets_of_only_zero_requirement_analytics_are_empty() {
        assert_eq!(
            gap_sets("macOS", vec![gap(false, &[]), gap(false, &[])]),
            Ok(vec![])
        );
    }

    fn reading(has_requirements: bool, missing: Vec<Value>) -> AnalyticReading {
        AnalyticReading {
            analytic: Some("AN0001".into()),
            has_requirements,
            missing: missing
                .into_iter()
                .map(|m| serde_json::from_value(m).expect("a missing log source"))
                .collect(),
        }
    }

    #[test]
    fn blind_platform_entries_shape_each_blind_analytic() {
        let gap = json!({ "log_source": "NSM:Flow", "data_components": ["Network Traffic"] });
        let entries = blind_platform_entries(
            "Windows",
            vec![reading(true, vec![gap.clone()]), reading(false, vec![])],
        )
        .expect("blind analytics");
        assert_eq!(
            entries.iter().map(|e| json!(e)).collect::<Vec<_>>(),
            vec![
                json!({ "platform": "Windows", "analytic": "AN0001", "no_log_sources": false, "missing": [gap] }),
                json!({ "platform": "Windows", "analytic": "AN0001", "no_log_sources": true, "missing": [] }),
            ]
        );
    }

    #[test]
    fn blind_platform_with_no_analytic_read_is_an_error() {
        let err =
            blind_platform_entries("Windows", vec![]).expect_err("must not drop the platform");
        assert!(err.contains("retry") && err.contains("Windows"), "{err}");
    }

    #[test]
    fn blind_platform_whose_analytic_reads_as_runnable_is_an_error() {
        let err = blind_platform_entries("Windows", vec![reading(true, vec![])])
            .expect_err("must not drop the platform");
        assert!(err.contains("retry") && err.contains("Windows"), "{err}");
    }

    fn pair(technique: &str, platform: &str) -> Pair {
        (technique.to_string(), platform.to_string())
    }

    fn analytic_row(technique: &str, platform: &str, attack_id: &str, concept_id: &str) -> Value {
        json!({ "technique": technique, "platform": platform,
                "analytic": attack_id, "analytic_concept_id": concept_id })
    }

    fn gap_row(concept_id: &str, platform: &str, key: &str, component: &str) -> Value {
        json!({ "analytic_concept_id": concept_id, "platform": platform, "name": key,
                "key": key, "channels": ["c"], "component": component })
    }

    #[test]
    fn a_requested_pair_with_no_analytic_row_is_graph_changed() {
        let pairs: BTreeSet<Pair> = [pair("t1", "Windows")].into();
        let readings = readings_from_analytics(&pairs, &[]).expect("readings");
        let windows = &readings[&pair("t1", "Windows")];
        assert!(windows.is_empty());
        assert_eq!(
            analytics_json("Windows", windows),
            Err(graph_changed("Windows"))
        );
        assert_eq!(
            blind_gap_sets("Windows", windows, &mut BTreeMap::new()),
            Err(graph_changed("Windows"))
        );
    }

    #[test]
    fn analytic_rows_key_by_pair_and_a_duplicate_attack_id_keeps_the_smallest_concept_id() {
        let pairs: BTreeSet<Pair> = [pair("t1", "Windows"), pair("t2", "Linux")].into();
        let rows = [
            analytic_row("t1", "Windows", "AN2", "a/z"),
            analytic_row("t1", "Windows", "AN1", "a/y"),
            analytic_row("t1", "Windows", "AN1", "a/x"),
            analytic_row("t1", "Windows", "AN1", "a/y"),
            analytic_row("t2", "Linux", "AN3", "a/w"),
        ];
        let readings = readings_from_analytics(&pairs, &rows).expect("readings");
        let ids = |p: &Pair| -> Vec<(Option<String>, String)> {
            readings[p]
                .iter()
                .map(|r| (r.analytic.clone(), r.concept_id.clone()))
                .collect()
        };
        assert_eq!(
            ids(&pair("t1", "Windows")),
            [
                (Some("AN1".into()), "a/x".into()),
                (Some("AN2".into()), "a/z".into())
            ]
        );
        assert_eq!(
            ids(&pair("t2", "Linux")),
            [(Some("AN3".into()), "a/w".into())]
        );
    }

    #[test]
    fn an_analytic_row_for_an_unrequested_pair_is_an_error() {
        let pairs: BTreeSet<Pair> = [pair("t1", "Windows")].into();
        let rows = [analytic_row("t1", "Linux", "AN1", "a/x")];
        assert!(readings_from_analytics(&pairs, &rows).is_err());
    }

    #[test]
    fn gaps_attach_by_analytic_and_platform_only_to_analytics_with_requirements() {
        let pairs: BTreeSet<Pair> = [pair("t1", "Windows"), pair("t1", "Linux")].into();
        let rows = [
            analytic_row("t1", "Windows", "AN1", "a/x"),
            analytic_row("t1", "Windows", "AN2", "a/y"),
            analytic_row("t1", "Linux", "AN1", "a/x"),
        ];
        let mut readings = readings_from_analytics(&pairs, &rows).expect("readings");
        mark_requirements(&mut readings, &[json!({ "analytic_concept_id": "a/x" })])
            .expect("requirements");
        attach_gaps(
            &mut readings,
            &[
                gap_row("a/x", "Windows", "k1", "Process Creation"),
                gap_row("a/x", "Linux", "k2", "Command Execution"),
                gap_row("a/x", "Windows", "k3", "Process Creation"),
            ],
        )
        .expect("gaps");

        let keys = |p: &Pair| -> Vec<(bool, Vec<String>)> {
            readings[p]
                .iter()
                .map(|r| {
                    let keys = r.gaps.iter().map(|g| g.key.clone()).collect();
                    (r.has_requirements, keys)
                })
                .collect()
        };
        assert_eq!(
            keys(&pair("t1", "Windows")),
            [(true, vec!["k1".into(), "k3".into()]), (false, vec![])]
        );
        assert_eq!(keys(&pair("t1", "Linux")), [(true, vec!["k2".into()])]);

        let mut sources = BTreeMap::new();
        let windows = &readings[&pair("t1", "Windows")];
        assert_eq!(
            blind_gap_sets("Windows", windows, &mut sources),
            Ok(vec![["k1", "k3"].iter().map(|k| k.to_string()).collect()])
        );
        assert_eq!(
            analytics_json("Windows", windows),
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
        let pairs: BTreeSet<Pair> = [pair("t1", "Windows")].into();
        let rows = [analytic_row("t1", "Windows", "AN1", "a/x")];
        let mut readings = readings_from_analytics(&pairs, &rows).expect("readings");
        mark_requirements(&mut readings, &[json!({ "analytic_concept_id": "a/x" })])
            .expect("requirements");
        let mut row = gap_row("a/x", "Windows", "k1", "unused");
        row.as_object_mut().expect("object").remove("component");
        attach_gaps(&mut readings, &[row]).expect("gaps");
        let windows = &readings[&pair("t1", "Windows")];
        let err = analytics_json("Windows", windows).expect_err("no component name");
        assert!(err.contains("has no name"), "{err}");
        assert!(err.contains("analytic 'a/x'"), "{err}");
        assert!(err.contains("log source '"), "{err}");
        assert!(blind_gap_sets("Windows", windows, &mut BTreeMap::new()).is_ok());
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

    #[test]
    fn precision_ratio_scores_positives() {
        assert_eq!(precision_ratio(3, 1), Some(0.75));
        assert_eq!(precision_ratio(0, 0), None);
        assert_eq!(precision_ratio(2, 0), Some(1.0));
        assert_eq!(precision_ratio(0, 4), Some(0.0));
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
}
