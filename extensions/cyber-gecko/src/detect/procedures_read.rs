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
    opt_str, read, read_rows,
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
    /// The claims holding at `point` that `actor` may see, strongest first.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
    ) -> Result<Claims, DetectError> {
        let mut claims = point_claims(graph, actor, point).await?;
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

    /// The procedures with a finding, by each ATT&CK id that one was made on.
    fn by_technique(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut found_on: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (procedure, findings) in &self.0 {
            for technique in findings.iter().flat_map(|f| &f.techniques) {
                let on = found_on.entry(technique.clone()).or_default();
                on.insert(procedure.clone());
            }
        }
        found_on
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
        let (
            mut found,
            proc_rows,
            Claims {
                mut on,
                unspecified,
            },
        ) = tokio::try_join!(
            Findings::read(graph, actor, point),
            read(graph, PROCEDURES, &[], &[]),
            Claims::read(graph, actor, point),
        )?;
        let found_on = found.by_technique();
        let mut rows = proc_rows
            .iter()
            .map(procedure_row)
            .collect::<Result<Vec<_>, _>>()?;
        for p in &mut rows {
            p.claims = on.remove(&p.concept_id).unwrap_or_default();
            p.latest_findings = found.latest_on(&p.concept_id);
        }
        rows.retain(|p| !p.retired || !p.claims.is_empty() || !p.latest_findings.is_empty());
        rows.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
        Ok(StoredProcedures {
            rows,
            unspecified,
            found_on,
        })
    }

    pub(super) fn rows(&self) -> &[ProcedureRow] {
        &self.rows
    }

    pub(super) fn found_on(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.found_on
    }

    /// Whether `row`'s file, a claim on it or a finding made on it ties it to a technique with
    /// one of `concept_ids`, or with the ATT&CK id `attack_id`.
    pub(super) fn ties(
        &self,
        row: &ProcedureRow,
        concept_ids: &BTreeSet<String>,
        attack_id: &str,
    ) -> bool {
        let on = |t: &String| concept_ids.contains(t);
        row.techniques.iter().any(|t| on(&t.concept_id))
            || row.claims.iter().any(|c| on(&c.technique.concept_id))
            || self
                .found_on
                .get(attack_id)
                .is_some_and(|found| found.contains(&row.concept_id))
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
    let stored = StoredProcedures::read(graph, actor, point).await?;
    let wanted = match &req.technique {
        None => None,
        Some(id) => {
            let techniques = techniques_of(graph, id).await?;
            if techniques.is_none() && !stored.found_on.contains_key(id) {
                return Err(no_technique(id));
            }
            Some((techniques.unwrap_or_default(), id))
        }
    };
    let selected = |p: &&ProcedureRow| match &wanted {
        None => true,
        Some((concept_ids, id)) => stored.ties(p, concept_ids, id),
    };
    let mut procedures: Vec<ProcedureRow> =
        stored.rows().iter().filter(selected).cloned().collect();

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
            let on_it = stored
                .unspecified
                .iter()
                .filter(|(t, _)| wanted.contains(t));
            on_it.map(|(_, cell)| cell.clone()).collect()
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
