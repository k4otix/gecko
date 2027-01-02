//! The procedures: every observable way to perform an ATT&CK technique that the
//! database holds, or those of one technique, each with the detection claims on it and the latest
//! findings.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};
use serde_json::Value;

use super::claims::{self, claims_of};
use super::detections::technique;
use super::findings_read::{FindingKey, Which, finding_keys, read_findings};
use super::matrix::claim_order;
use super::telemetry::strings;
use super::{
    ClaimCell, DetectError, Finding, FindingsBy, OtherWays, ProcedureClaim, ProcedureRow,
    Procedures, ProceduresBasis, ProceduresRequest, ReferenceBasis, TechniqueBrief, field,
    live_replacements, opt_str, read, read_rows,
};
use crate::procedures::resolve_techniques;

/// What is read of a procedure `$p` with the concept id `$id`.
const PROCEDURE_FETCH: &str = "fetch { \
       \"concept_id\": $id, \"title\": $p.title, \"status\": $p.okf-status, \
       \"retired_at\": $p.retired-at, \
       \"platforms\": [ $p.platform ], \"log_sources\": [ $p.log-source-name ], \
       \"techniques\": [ \
         match $l isa procedure-of, links (procedure: $p, technique: $t); \
         fetch { \
           \"technique_concept_id\": $t.concept-id, \"attack_id\": $t.attack-id, \
           \"retired\": $t.retired-attack-id, \"name\": $t.title, \
           \"revoked\": $t.revoked, \"deprecated\": $t.deprecated, \
           \"retired_at\": $t.retired-at \
         }; \
       ] \
     };";

/// The procedures whose files list each requested technique.
const OF_TECHNIQUE: &str = "given $tid: string; \
     match $tc isa concept-id; $tc == $tid; \
     match $t isa attack-pattern, has $tc; \
           $l isa procedure-of, links (procedure: $p, technique: $t); \
     fetch { \"concept_id\": $p.concept-id };";

/// The procedure named by each requested holding visible claim belief id.
const NAMED: &str = "given $bid: string; \
     match $bc isa concept-id; $bc == $bid; \
     match $b isa belief, has $bc; \
           $c isa claim-procedure, \
           links (procedure-claim: $b, claimed-procedure: $p), has procedure-hash $h; \
     fetch { \"belief_id\": $bc, \"procedure\": $p.concept-id, \
             \"claimed_hash\": $h, \"definition_hash\": $p.definition-hash };";

/// The claims holding at a point.
struct Claims {
    /// Those on each procedure, by its concept id.
    on: BTreeMap<String, Vec<ProcedureClaim>>,
    /// Those that name no procedure, each beside its technique's concept id.
    unspecified: Vec<(String, ClaimCell)>,
}

impl Claims {
    /// The claims of `which` holding at `point` that `actor` may see, strongest first.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
        which: claims::Which<'_>,
    ) -> Result<Claims, DetectError> {
        let mut claims = claims_of(graph, actor, point, which).await?;
        claims.sort_by(|a, b| claim_order(&a.cell, &b.cell));

        let mut named = BTreeMap::new();
        if !claims.is_empty() {
            let unique_ids: BTreeSet<&str> =
                claims.iter().map(|c| c.cell.belief_id.as_str()).collect();
            let ids: Vec<Vec<&str>> = unique_ids.into_iter().map(|id| vec![id]).collect();
            for row in read_rows(graph, NAMED, &["bid"], &ids).await? {
                let changed = field(&row, "claimed_hash")? != field(&row, "definition_hash")?;
                named.insert(
                    field(&row, "belief_id")?,
                    (field(&row, "procedure")?, changed),
                );
            }
        }

        let mut out = Claims {
            on: BTreeMap::new(),
            unspecified: Vec::new(),
        };
        for claim in claims {
            match named.remove(&claim.cell.belief_id) {
                None => out.unspecified.push((claim.technique, claim.cell)),
                Some((procedure, definition_changed)) => {
                    let on = ProcedureClaim {
                        claim: claim.cell,
                        technique: TechniqueBrief {
                            concept_id: claim.technique,
                            attack_id: claim.attack_id,
                        },
                        definition_changed,
                    };
                    out.on.entry(procedure).or_default().push(on);
                }
            }
        }
        Ok(out)
    }
}

/// The findings holding at a point.
#[derive(Default)]
struct Findings {
    /// The latest on each procedure, by its concept id: one for each platform and outcome.
    latest: BTreeMap<String, Vec<Finding>>,
    /// The procedures with a finding, not only a latest one, by the ATT&CK id it was made on.
    found_on: BTreeMap<String, BTreeSet<String>>,
}

impl Findings {
    /// The findings holding at `point` that `actor` may see: those on `procedures`, or all
    /// without it. Only the latest are read whole.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
        procedures: Option<&[String]>,
    ) -> Result<Findings, DetectError> {
        let which = procedures.map_or(Which::All, Which::On);
        let keys = finding_keys(graph, actor, point, which).await?;
        let found_on = by_technique(&keys);
        let mut seen = BTreeSet::new();
        // The latest period comes first on each procedure.
        let first = keys
            .iter()
            .filter(|f| seen.insert((&f.procedure, &f.platform, f.outcome)));
        let ids: Vec<String> = first.map(|f| f.belief_id.clone()).collect();
        let mut latest: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
        for finding in read_findings(graph, actor, point, Which::Beliefs(&ids)).await? {
            let procedure = finding.procedure.concept_id.clone();
            latest.entry(procedure).or_default().push(finding);
        }
        for findings in latest.values_mut() {
            findings.sort_by(|a, b| (&a.platform, a.outcome).cmp(&(&b.platform, b.outcome)));
        }
        Ok(Findings { latest, found_on })
    }
}

/// The procedures of `findings`, by each ATT&CK id that one was made on.
fn by_technique(findings: &[FindingKey]) -> BTreeMap<String, BTreeSet<String>> {
    let mut found_on: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for finding in findings {
        for technique in &finding.techniques {
            let on = found_on.entry(technique.clone()).or_default();
            on.insert(finding.procedure.clone());
        }
    }
    found_on
}

/// The stored procedures at a point, with the claims on them and the latest findings.
pub(super) struct StoredProcedures {
    /// By concept id. A retired one is here only for its claims and findings.
    rows: Vec<ProcedureRow>,
    /// The claims that name no procedure, each beside its technique's concept id, strongest
    /// first.
    pub(super) unspecified: Vec<(String, ClaimCell)>,
    /// The procedures with a finding, not only a latest one, by the ATT&CK id it was made on.
    found_on: BTreeMap<String, BTreeSet<String>>,
}

impl StoredProcedures {
    /// Every procedure, with the claims and findings holding at `point` that `actor` may see.
    pub(super) async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
    ) -> Result<StoredProcedures, DetectError> {
        let every = format!("match $p isa attack-procedure, has concept-id $id; {PROCEDURE_FETCH}");
        let (found, rows, claims) = tokio::try_join!(
            Findings::read(graph, actor, point, None),
            read(graph, &every, &[], &[]),
            Claims::read(graph, actor, point, claims::Which::All),
        )?;
        StoredProcedures::new(&rows, claims, found)
    }

    /// Those of [`StoredProcedures::read`] that `technique` selects: the procedures whose files
    /// list it, by its concept ids, and those with a claim on it or a finding made on it, by its
    /// ATT&CK id, each with all its claims and latest findings. `unspecified` has only the
    /// claims on it. `None` when neither ATT&CK nor such a finding has it.
    async fn of_technique(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
        technique: &str,
    ) -> Result<Option<StoredProcedures>, DetectError> {
        let by = FindingsBy::Technique(technique.into());
        let (known, found) = tokio::try_join!(
            techniques_of(graph, technique),
            finding_keys(graph, actor, point, Which::By(&by)),
        )?;
        if known.is_none() && found.is_empty() {
            return Ok(None);
        }
        let known = known.unwrap_or_default();
        let known: Vec<&str> = known.iter().map(String::as_str).collect();
        let listed: Vec<Vec<&str>> = known.iter().map(|id| vec![*id]).collect();
        let (listed, on_it) = tokio::try_join!(
            read_rows(graph, OF_TECHNIQUE, &["tid"], &listed),
            Claims::read(graph, actor, point, claims::Which::Techniques(&known)),
        )?;
        let mut ids: BTreeSet<String> = found.into_iter().map(|f| f.procedure).collect();
        ids.extend(on_it.on.into_keys());
        for row in &listed {
            ids.insert(field(row, "concept_id")?);
        }

        let ids: Vec<String> = ids.into_iter().collect();
        let each: Vec<&str> = ids.iter().map(String::as_str).collect();
        let rows: Vec<Vec<&str>> = each.iter().map(|id| vec![*id]).collect();
        let these = format!(
            "given $pid: string; match $id isa concept-id; $id == $pid; \
             match $p isa attack-procedure, has $id; {PROCEDURE_FETCH}"
        );
        let (found, rows, claims) = tokio::try_join!(
            Findings::read(graph, actor, point, Some(&ids)),
            read_rows(graph, &these, &["pid"], &rows),
            Claims::read(graph, actor, point, claims::Which::Procedures(&each)),
        )?;
        let claims = Claims {
            unspecified: on_it.unspecified,
            ..claims
        };
        StoredProcedures::new(&rows, claims, found).map(Some)
    }

    fn new(
        rows: &[Value],
        mut claims: Claims,
        mut found: Findings,
    ) -> Result<StoredProcedures, DetectError> {
        let mut rows = rows
            .iter()
            .map(procedure_row)
            .collect::<Result<Vec<_>, _>>()?;
        for p in &mut rows {
            p.claims = claims.on.remove(&p.concept_id).unwrap_or_default();
            p.latest_findings = found.latest.remove(&p.concept_id).unwrap_or_default();
        }
        rows.retain(|p| !p.retired || !p.claims.is_empty() || !p.latest_findings.is_empty());
        rows.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
        Ok(StoredProcedures {
            rows,
            unspecified: claims.unspecified,
            found_on: found.found_on,
        })
    }

    pub(super) fn rows(&self) -> &[ProcedureRow] {
        &self.rows
    }

    pub(super) fn found_on(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.found_on
    }
}

/// The concept ids of the techniques that have or had the ATT&CK id `id`, or `None` when
/// ATT&CK has none.
pub(super) async fn techniques_of(
    graph: &dyn GraphReader,
    id: &str,
) -> Result<Option<BTreeSet<String>>, DetectError> {
    let found = resolve_techniques(graph, &BTreeSet::from([id.to_string()])).await?;
    Ok(found.into_values().next().map(|t| t.concept_ids))
}

pub(super) fn no_technique(id: &str) -> DetectError {
    DetectError::NotFound {
        resource: "technique".into(),
        id: id.to_string(),
        message: format!("the database holds no ATT&CK technique '{id}'"),
    }
}

/// The stored procedures that `req` selects, by concept id, with the claims on them that
/// hold at `point` and `actor` may see, and the latest such findings. A technique selects the
/// procedures whose files list it and those with a claim on it or a finding made on it. A
/// retired procedure is listed only for its claims and findings. Refuses a technique that
/// neither ATT&CK nor such a finding has, which an empty list would hide.
pub async fn procedures(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ProceduresRequest,
) -> Result<Procedures, DetectError> {
    let stored = match &req.technique {
        None => StoredProcedures::read(graph, actor, point).await?,
        Some(id) => StoredProcedures::of_technique(graph, actor, point, id)
            .await?
            .ok_or_else(|| no_technique(id))?,
    };
    let mut procedures = stored.rows;

    let techniques = || procedures.iter().flat_map(|p| &p.techniques);
    let retired: BTreeSet<String> = techniques()
        .filter(|t| !t.live)
        .map(|t| t.concept_id.clone())
        .collect();
    if !retired.is_empty() {
        let replacements = live_replacements(graph, &retired, "attack-pattern").await?;
        for t in procedures.iter_mut().flat_map(|p| &mut p.techniques) {
            t.replaced_by = replacements.get(&t.concept_id).cloned();
        }
    }
    Ok(Procedures {
        basis: ProceduresBasis {
            claims: point.basis(),
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
        },
        procedures,
        unspecified_claims: req.technique.as_ref().map(|_| {
            let on_it = stored.unspecified.into_iter();
            on_it.map(|(_, cell)| cell).collect()
        }),
        other_ways: req.technique.as_ref().map(|_| OtherWays::Unknown),
    })
}

/// A procedure's row, its lists sorted and its claims not yet read.
fn procedure_row(row: &Value) -> Result<ProcedureRow, DetectError> {
    let sorted = |name| -> Result<Vec<String>, DetectError> {
        let mut values = strings(row, name).map_err(DetectError::Malformed)?;
        values.sort();
        Ok(values)
    };
    let mut techniques = row["techniques"]
        .as_array()
        .ok_or_else(|| {
            DetectError::Malformed(format!("a procedure row has no `techniques`: {row}"))
        })?
        .iter()
        .map(technique)
        .collect::<Result<Vec<_>, _>>()?;
    techniques.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
    Ok(ProcedureRow {
        concept_id: field(row, "concept_id")?,
        title: opt_str(row, "title"),
        status: opt_str(row, "status"),
        techniques,
        platforms: sorted("platforms")?,
        log_sources: sorted("log_sources")?,
        retired: !row["retired_at"].is_null(),
        claims: vec![],
        latest_findings: vec![],
    })
}
