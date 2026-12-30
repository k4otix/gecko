//! The procedures: every observable way to perform an ATT&CK technique that the
//! database holds, or those of one technique, each with the detection claims on it.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};
use serde_json::Value;

use super::claims::point_claims;
use super::detections::technique;
use super::matrix::claim_order;
use super::telemetry::strings;
use super::{
    ClaimCell, DetectError, OtherWays, ProcedureClaim, ProcedureRow, Procedures, ProceduresBasis,
    ProceduresRequest, ReferenceBasis, TechniqueBrief, field, live_replacements, opt_str, read,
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
/// hold at `point` and `actor` may see. A technique selects the procedures whose files list
/// it and those with a claim on it. A retired procedure is listed only for its claims.
/// Refuses a technique that ATT&CK does not have, which an empty list would hide.
pub async fn procedures(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ProceduresRequest,
) -> Result<Procedures, DetectError> {
    let wanted = match &req.technique {
        None => None,
        Some(id) => Some(
            techniques_of(graph, id)
                .await?
                .ok_or_else(|| no_technique(id))?,
        ),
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
    }
    procedures.retain(|p| !p.retired || !p.claims.is_empty());
    if let Some(wanted) = &wanted {
        let listed = |p: &ProcedureRow| p.techniques.iter().any(|t| wanted.contains(&t.concept_id));
        let claimed = |p: &ProcedureRow| {
            p.claims
                .iter()
                .any(|c| wanted.contains(&c.technique.concept_id))
        };
        procedures.retain(|p| listed(p) || claimed(p));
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
        unspecified_claims: wanted.as_ref().map(|wanted| {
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
    })
}
