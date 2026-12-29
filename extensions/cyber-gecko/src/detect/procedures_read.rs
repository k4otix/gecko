//! The procedures: every observable way to perform an ATT&CK technique that the
//! database holds, or those of one technique.

use std::collections::BTreeSet;

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::detections::technique;
use super::telemetry::strings;
use super::{
    DetectError, OtherWays, ProcedureRow, Procedures, ProceduresRequest, field, live_replacements,
    opt_str, read,
};
use crate::procedures::resolve_techniques;

/// Every procedure whose file its bundle still has, with its techniques. `live` would name
/// `revoked`, which a procedure cannot own.
const PROCEDURES: &str = "match $p isa attack-procedure, has concept-id $id; \
     not { $p has retired-at $gone; }; \
     fetch { \
       \"concept_id\": $id, \"title\": $p.title, \"status\": $p.okf-status, \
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

/// The stored procedures that `req` selects, by concept id. Refuses a technique that
/// ATT&CK does not have, which an empty list would hide.
pub async fn procedures(
    graph: &dyn GraphReader,
    req: &ProceduresRequest,
) -> Result<Procedures, DetectError> {
    let wanted = match &req.technique {
        None => None,
        Some(id) => {
            let found = resolve_techniques(graph, &BTreeSet::from([id.clone()])).await?;
            let technique = found
                .into_values()
                .next()
                .ok_or_else(|| DetectError::NotFound {
                    resource: "technique".into(),
                    id: id.clone(),
                    message: format!("the database holds no ATT&CK technique '{id}'"),
                })?;
            Some(technique.concept_ids)
        }
    };

    let mut procedures = read(graph, PROCEDURES, &[], &[])
        .await?
        .iter()
        .map(procedure_row)
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(wanted) = &wanted {
        procedures.retain(|p| p.techniques.iter().any(|t| wanted.contains(&t.concept_id)));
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
        procedures,
        other_ways: wanted.map(|_| OtherWays::Unknown),
    })
}

/// A procedure's row, its lists sorted.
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
    })
}
