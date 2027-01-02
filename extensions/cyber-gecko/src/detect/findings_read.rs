//! The findings of one procedure, technique or hunt, each with the scope it was made in, and
//! the procedures that lack one.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BitemporalPoint, DateTime, GraphReader};
use serde_json::Value;

use super::claim_procedure::{named_procedure, no_procedure};
use super::detections::{
    BELIEF_FETCH, Params, endings_fetch, list, opt_f64, owners, required_dt, scheduled_ending,
    visibility,
};
use super::finding::no_hunt;
use super::point::holds;
use super::procedures_read::{no_technique, techniques_of};
use super::telemetry::strings;
use super::{
    DetectError, Finding, FindingHunt, FindingOutcome, Findings, FindingsBasis, FindingsBy,
    HuntShown, ReferenceBasis, SensorCheck, WithoutFindings, field, method, opt_str, read,
    read_rows,
};

/// Live procedures linked to the requested technique concept id.
const PROCEDURES_OF_TECHNIQUE: &str = "given $tid: string; \
     match $tc isa concept-id; $tc == $tid; \
     match $t isa attack-pattern, has $tc; \
           procedure-of (procedure: $p, technique: $t); \
           $p isa attack-procedure; \
           not { $p has retired-at $gone; }; \
     fetch { \"concept_id\": $p.concept-id, \"title\": $p.title, \"status\": $p.okf-status, \
             \"platforms\": [ $p.platform ] };";

/// Live procedures linked to the requested hunt concept id.
const PROCEDURES_OF_HUNT: &str = "given $hid: string; \
     match $hc isa concept-id; $hc == $hid; \
     match $h isa threat-hunt, has $hc; \
           hunt-procedure (hunted-procedure: $p, hunt: $h); \
           $p isa attack-procedure; \
           not { $p has retired-at $gone; }; \
     fetch { \"concept_id\": $p.concept-id, \"title\": $p.title, \"status\": $p.okf-status, \
             \"platforms\": [ $p.platform ] };";

/// Which findings to read.
pub(super) enum Which<'a> {
    All,
    By(&'a FindingsBy),
    /// Those on any of these procedures, by concept id.
    On(&'a [String]),
    /// These, by belief id.
    Beliefs(&'a [String]),
}

impl Which<'_> {
    /// The stages that bind what is asked for, from its id `$id`, and the values of that; none
    /// for all.
    fn given(&self) -> (&'static str, Option<Vec<&str>>) {
        const PROCEDURE: &str = "match $pc isa concept-id; $pc == $id; \
             match $p isa attack-procedure, has $pc;";
        match self {
            Which::All => ("", None),
            Which::By(FindingsBy::Procedure(id)) => (PROCEDURE, Some(vec![id])),
            Which::On(ids) => (PROCEDURE, Some(ids.iter().map(String::as_str).collect())),
            Which::By(FindingsBy::Technique(id)) => (
                "match $sel isa finding-attack-id; $sel == $id; \
                 match $st isa finding-technique, links (technique-finding: $b), has $sel;",
                Some(vec![id]),
            ),
            Which::By(FindingsBy::Hunt(id)) => (
                "match $sel isa concept-id; $sel == $id; \
                 match $sx isa threat-hunt, has $sel; \
                       $sh isa finding-hunt, links (hunt-finding: $b, searching-hunt: $sx);",
                Some(vec![id]),
            ),
            Which::Beliefs(ids) => (
                "match $bc isa concept-id; $bc == $id; match $b isa belief, has $bc;",
                Some(ids.iter().map(String::as_str).collect()),
            ),
        }
    }
}

/// Reads `fetch` of each finding `$b` on `$p`, by the edge `$f`, that `which` selects, that
/// holds at `point` and that `actor` may see.
async fn read_which(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    which: Which<'_>,
    fetch: &str,
) -> Result<Vec<Value>, DetectError> {
    let params = Params::new(point, actor);
    let (given, ids) = which.given();
    let body = format!(
        "{given} match $f isa procedure-finding, links (finding: $b, examined-procedure: $p), \
                       has procedure-hash $ph; {} {} fetch {{ {fetch} }};",
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor"),
    );
    match ids {
        None => params.read(graph, &body).await,
        Some(ids) => params.read_each(graph, "id", &ids, &body).await,
    }
}

/// A finding as far as it takes to tell which are the latest.
pub(super) struct FindingKey {
    pub(super) belief_id: String,
    pub(super) procedure: String,
    /// The ATT&CK ids of the techniques that it was made on.
    pub(super) techniques: Vec<String>,
    pub(super) platform: String,
    pub(super) outcome: FindingOutcome,
    from: DateTime,
    to: DateTime,
}

/// The findings that `which` selects, as [`read_findings`] has them and in its order.
pub(super) async fn finding_keys(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    which: Which<'_>,
) -> Result<Vec<FindingKey>, DetectError> {
    let fetch = "\"belief_id\": $b.concept-id, \"concept_id\": $p.concept-id, \
         \"outcome\": $f.finding-outcome, \"platform\": $f.platform, \
         \"from\": $f.searched-from, \"to\": $f.searched-to, \
         \"techniques\": [ \
           match $t isa finding-technique, links (technique-finding: $b), \
                 has finding-attack-id $a; \
           fetch { \"id\": $a }; ]";
    let rows = read_which(graph, actor, point, which, fetch).await?;
    let key = |row: &Value| {
        let techniques = list(row, "techniques")?.iter().map(|t| field(t, "id"));
        Ok(FindingKey {
            belief_id: field(row, "belief_id")?,
            procedure: field(row, "concept_id")?,
            techniques: techniques.collect::<Result<_, DetectError>>()?,
            platform: field(row, "platform")?,
            outcome: outcome(row)?,
            from: required_dt(row, "from")?,
            to: required_dt(row, "to")?,
        })
    };
    let mut keys = rows
        .iter()
        .map(key)
        .collect::<Result<Vec<_>, DetectError>>()?;
    keys.sort_by(|a, b| {
        let period = |f: &FindingKey| (Reverse(f.to), Reverse(f.from));
        (&a.procedure, period(a), &a.belief_id).cmp(&(&b.procedure, period(b), &b.belief_id))
    });
    Ok(keys)
}

/// The findings that `which` selects, that hold at `point` and that `actor` may see: by
/// procedure, and the latest period first in each.
pub(super) async fn read_findings(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    which: Which<'_>,
) -> Result<Vec<Finding>, DetectError> {
    let fetch = format!(
        "\"belief_id\": $b.concept-id, \"text\": $b.title, \
         \"confidence\": $b.confidence, {BELIEF_FETCH}, {}, \
         \"concept_id\": $p.concept-id, \"title\": $p.title, \
         \"retired_at\": $p.retired-at, \"claimed_hash\": $ph, \
         \"definition_hash\": $p.definition-hash, \
         \"outcome\": $f.finding-outcome, \"platform\": $f.platform, \
         \"from\": $f.searched-from, \"to\": $f.searched-to, \
         \"location\": $f.searched-location, \"not_examined\": $f.not-examined, \
         \"because\": $f.inconclusive-because, \"check\": $f.sensor-check, \
         \"sources\": [ \
           match $s isa finding-source, links (sourced-finding: $b), \
                 has log-source-name $n; \
           fetch {{ \"name\": $n }}; ], \
         \"techniques\": [ \
           match $t isa finding-technique, links (technique-finding: $b), \
                 has finding-attack-id $a; \
           fetch {{ \"id\": $a }}; ], \
         \"hunts\": [ \
           match $l isa finding-hunt, links (hunt-finding: $b, searching-hunt: $h); \
           fetch {{ \"concept_id\": $h.concept-id, \"title\": $h.title, \
                   \"retired_at\": $h.retired-at }}; ]",
        endings_fetch(point),
    );
    let rows = read_which(graph, actor, point, which, &fetch).await?;
    let mut findings = rows
        .iter()
        .map(|row| finding(row, point.valid_at()))
        .collect::<Result<Vec<_>, _>>()?;
    findings.sort_by(|a, b| {
        let key = |f: &Finding| (Reverse(f.to), Reverse(f.from));
        (&a.procedure.concept_id, key(a), &a.belief_id).cmp(&(
            &b.procedure.concept_id,
            key(b),
            &b.belief_id,
        ))
    });
    Ok(findings)
}

fn unknown(row: &Value, what: &str, value: &str) -> DetectError {
    DetectError::Malformed(format!("an unknown {what} `{value}`: {row}"))
}

fn outcome(row: &Value) -> Result<FindingOutcome, DetectError> {
    let outcome = field(row, "outcome")?;
    FindingOutcome::from_str(&outcome).ok_or_else(|| unknown(row, "finding outcome", &outcome))
}

/// A finding's row, its age as of `at`.
fn finding(row: &Value, at: DateTime) -> Result<Finding, DetectError> {
    let sorted = |name: &str, inner: &str| {
        let values = list(row, name)?.iter().map(|v| field(v, inner));
        let mut values = values.collect::<Result<Vec<_>, _>>()?;
        values.sort();
        Ok::<_, DetectError>(values)
    };
    let hunt = match list(row, "hunts")? {
        [] => None,
        [hunt] => {
            let retired = !hunt["retired_at"].is_null();
            Some(FindingHunt {
                concept_id: field(hunt, "concept_id")?,
                title: opt_str(hunt, "title").filter(|_| !retired),
                retired,
            })
        }
        several => {
            return Err(DetectError::Malformed(format!(
                "a finding names {} hunts, not one: {row}",
                several.len()
            )));
        }
    };
    let sensor_check = opt_str(row, "check")
        .map(|c| SensorCheck::from_str(&c).ok_or_else(|| unknown(row, "sensor check", &c)))
        .transpose()?;
    let to = required_dt(row, "to")?;
    let method = method(row)?;
    Ok(Finding {
        belief_id: field(row, "belief_id")?,
        text: field(row, "text")?,
        procedure: named_procedure(row)?,
        techniques: sorted("techniques", "id")?,
        platform: field(row, "platform")?,
        outcome: outcome(row)?,
        hunt,
        from: required_dt(row, "from")?,
        to,
        age_days: (at.date_naive() - to.date_naive()).num_days().max(0),
        location: field(row, "location")?,
        log_sources: sorted("sources", "name")?,
        not_examined: opt_str(row, "not_examined"),
        inconclusive_because: opt_str(row, "because"),
        sensor_check,
        entrenchment: method.tier(),
        confidence: opt_f64(row, "confidence")?,
        visibility: visibility(row)?,
        owners: owners(row)?,
        method,
        ending: scheduled_ending(row)?,
    })
}

/// The procedures from `rows` that are not skipped by `skip` and that have a platform without
/// one of `findings`, each with those platforms, by concept id.
fn without_from_rows(
    rows: Vec<Value>,
    findings: &[Finding],
    skip: impl Fn(&str) -> bool,
) -> Result<Vec<WithoutFindings>, DetectError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for row in rows {
        let concept_id = field(&row, "concept_id")?;
        if skip(&concept_id) || !seen.insert(concept_id.clone()) {
            continue;
        }
        let on = findings
            .iter()
            .filter(|f| f.procedure.concept_id == concept_id);
        let covered: BTreeSet<&str> = on.map(|f| f.platform.as_str()).collect();
        let mut platforms = strings(&row, "platforms").map_err(DetectError::Malformed)?;
        platforms.retain(|p| !covered.contains(p.as_str()));
        platforms.sort();
        if !platforms.is_empty() {
            out.push(WithoutFindings {
                concept_id,
                title: opt_str(&row, "title"),
                status: opt_str(&row, "status"),
                platforms,
            });
        }
    }
    out.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
    Ok(out)
}

/// Whether the procedure `id` is stored and its file is in its bundle.
async fn is_present(graph: &dyn GraphReader, id: &str) -> Result<bool, DetectError> {
    let rows = read(
        graph,
        "given $id: string; \
         match $p isa attack-procedure, has concept-id $i; $i == $id; \
               not { $p has retired-at $gone; }; \
         fetch { \"id\": $i };",
        &["id"],
        &[id],
    )
    .await?;
    Ok(!rows.is_empty())
}

/// The stored hunt `id`, also a retired one.
async fn hunt(graph: &dyn GraphReader, id: &str) -> Result<Option<HuntShown>, DetectError> {
    let rows = read(
        graph,
        "given $id: string; \
         match $h isa threat-hunt, has concept-id $i; $i == $id; \
         fetch { \"concept_id\": $i, \"title\": $h.title, \
                 \"hypothesis\": $h.hunt-hypothesis, \"retired_at\": $h.retired-at };",
        &["id"],
        &[id],
    )
    .await?;
    let shown = |row: &Value| {
        let retired = !row["retired_at"].is_null();
        Ok(HuntShown {
            concept_id: field(row, "concept_id")?,
            title: opt_str(row, "title").filter(|_| !retired),
            hypothesis: opt_str(row, "hypothesis").filter(|_| !retired),
            retired,
        })
    };
    rows.first().map(shown).transpose()
}

/// The findings that `by` selects, that hold at `point` and that `actor` may see, and the
/// procedures that lack one.
///
/// A technique's findings are those that carry its ATT&CK id, whatever their procedures list
/// now. Refuses a procedure or a hunt that is absent and, in the same words, a retired one
/// without such a finding; and an ATT&CK id that neither ATT&CK nor such a finding has.
pub async fn findings(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    by: FindingsBy,
) -> Result<Findings, DetectError> {
    let mut shown = None;
    let (findings, without_findings) = match &by {
        FindingsBy::Procedure(id) => {
            let findings = read_findings(graph, actor, point, Which::By(&by)).await?;
            if findings.is_empty() && !is_present(graph, id).await? {
                return Err(no_procedure(id));
            }
            (findings, None)
        }
        FindingsBy::Technique(id) => {
            let (findings, techniques) = tokio::try_join!(
                read_findings(graph, actor, point, Which::By(&by)),
                techniques_of(graph, id),
            )?;
            if findings.is_empty() && techniques.is_none() {
                return Err(no_technique(id));
            }
            let techniques = techniques.unwrap_or_default();
            // One finding on any platform is one, so a procedure is listed whole or not at all.
            let found: BTreeSet<&str> = findings
                .iter()
                .map(|f| f.procedure.concept_id.as_str())
                .collect();
            let lacking = if techniques.is_empty() {
                Vec::new()
            } else {
                let ids: Vec<Vec<&str>> = techniques.iter().map(|t| vec![t.as_str()]).collect();
                let rows = read_rows(graph, PROCEDURES_OF_TECHNIQUE, &["tid"], &ids).await?;
                without_from_rows(rows, &[], |cid| found.contains(cid))?
            };
            (findings, Some(lacking))
        }
        FindingsBy::Hunt(id) => {
            let hunt_ids = [id.as_str()];
            let (findings, hunt_row, proc_rows) = tokio::try_join!(
                read_findings(graph, actor, point, Which::By(&by)),
                hunt(graph, id),
                read(graph, PROCEDURES_OF_HUNT, &["hid"], &hunt_ids),
            )?;
            shown = hunt_row;
            if shown.as_ref().is_none_or(|h| h.retired) && findings.is_empty() {
                return Err(no_hunt(id));
            }
            let lacking = without_from_rows(proc_rows, &findings, |_| false)?;
            (findings, Some(lacking))
        }
    };
    Ok(Findings {
        basis: FindingsBasis {
            findings: point.basis(),
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
        },
        hunt: shown,
        findings,
        without_findings,
    })
}
