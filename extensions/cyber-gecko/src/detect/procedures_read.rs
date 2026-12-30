//! The procedures: every observable way to perform an ATT&CK technique that the
//! database holds, or those of one technique, each with the detection claims on it and the latest
//! findings.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};
use serde_json::Value;

use super::claims::point_claims;
use super::detections::technique;
use super::findings_read::read_findings;
use super::matrix::claim_order;
use super::telemetry::strings;
use super::{
    ClaimCell, DetectError, Finding, OtherWays, ProcedureClaim, ProcedureRow, Procedures,
    ProceduresBasis, ProceduresRequest, ReferenceBasis, TechniqueBrief, field, live_replacements,
    opt_str, read,
};
use crate::procedures::resolve_techniques;

/// Every procedure, with its techniques.
const PROCEDURES: &str = "match $p isa attack-procedure, has concept-id $id; \
     fetch { \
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

/// Every claim that names a procedure, whoever may see it and whether or not it holds. Only
/// what joins a claim of [`point_claims`] may reach a reply.
const NAMED: &str = "match $c isa claim-procedure, \
           links (procedure-claim: $b, claimed-procedure: $p), has procedure-hash $h; \
     fetch { \"belief_id\": $b.concept-id, \"procedure\": $p.concept-id, \
             \"claimed_hash\": $h, \"definition_hash\": $p.definition-hash };";

/// The claims holding at a point.
struct Claims {
    /// Those on each procedure, by its concept id.
    on: BTreeMap<String, Vec<ProcedureClaim>>,
    /// Those that name no procedure, each beside its technique's concept id.
    unspecified: Vec<(String, ClaimCell)>,
}

impl Claims {
    /// The claims holding at `point` that `actor` may see, strongest first.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
    ) -> Result<Claims, DetectError> {
        let mut named = BTreeMap::new();
        for row in read(graph, NAMED, &[], &[]).await? {
            let changed = field(&row, "claimed_hash")? != field(&row, "definition_hash")?;
            named.insert(
                field(&row, "belief_id")?,
                (field(&row, "procedure")?, changed),
            );
        }
        let mut claims = point_claims(graph, actor, point).await?;
        claims.sort_by(|a, b| claim_order(&a.cell, &b.cell));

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

/// The findings holding at a point on each procedure, by its concept id, the latest period
/// first.
struct Findings(BTreeMap<String, Vec<Finding>>);

impl Findings {
    /// The findings holding at `point` that `actor` may see.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
    ) -> Result<Findings, DetectError> {
        let mut on: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
        for finding in read_findings(graph, actor, point, None).await? {
            let procedure = finding.procedure.concept_id.clone();
            on.entry(procedure).or_default().push(finding);
        }
        Ok(Findings(on))
    }

    /// The procedures with a finding made on the ATT&CK id `technique`.
    fn procedures_on(&self, technique: &str) -> BTreeSet<String> {
        let carries = |f: &Finding| f.techniques.iter().any(|t| t == technique);
        let on = self.0.iter().filter(|(_, all)| all.iter().any(carries));
        on.map(|(procedure, _)| procedure.clone()).collect()
    }

    /// Takes the first finding on `procedure` for each platform and outcome.
    fn latest_on(&mut self, procedure: &str) -> Vec<Finding> {
        let mut latest = BTreeMap::new();
        for finding in self.0.remove(procedure).unwrap_or_default() {
            let key = (finding.platform.clone(), finding.outcome);
            latest.entry(key).or_insert(finding);
        }
        latest.into_values().collect()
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
    let mut found = Findings::read(graph, actor, point).await?;
    let wanted = match &req.technique {
        None => None,
        Some(id) => {
            let techniques = techniques_of(graph, id).await?;
            let on = found.procedures_on(id);
            if techniques.is_none() && on.is_empty() {
                return Err(no_technique(id));
            }
            Some((techniques.unwrap_or_default(), on))
        }
    };

    let mut procedures = read(graph, PROCEDURES, &[], &[])
        .await?
        .iter()
        .map(procedure_row)
        .collect::<Result<Vec<_>, _>>()?;
    let Claims {
        mut on,
        unspecified,
    } = Claims::read(graph, actor, point).await?;
    for p in &mut procedures {
        p.claims = on.remove(&p.concept_id).unwrap_or_default();
        p.latest_findings = found.latest_on(&p.concept_id);
    }
    procedures.retain(|p| !p.retired || !p.claims.is_empty() || !p.latest_findings.is_empty());
    if let Some((wanted, found_on)) = &wanted {
        let listed = |p: &ProcedureRow| p.techniques.iter().any(|t| wanted.contains(&t.concept_id));
        let claimed = |p: &ProcedureRow| {
            p.claims
                .iter()
                .any(|c| wanted.contains(&c.technique.concept_id))
        };
        procedures.retain(|p| listed(p) || claimed(p) || found_on.contains(&p.concept_id));
    }
    procedures.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));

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
        unspecified_claims: wanted.as_ref().map(|(wanted, _)| {
            let on_it = unspecified.into_iter().filter(|(t, _)| wanted.contains(t));
            on_it.map(|(_, cell)| cell).collect()
        }),
        other_ways: wanted.map(|_| OtherWays::Unknown),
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
