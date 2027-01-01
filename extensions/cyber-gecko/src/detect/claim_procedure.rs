//! The procedure a detection claim names: which one a claim may name, and the
//! `claim-procedure` edge that holds it.

use std::collections::BTreeSet;

use gecko_extension_api::{BeliefEdge, GraphReader, GraphValue};
use serde_json::Value;

use super::detections::list;
use super::telemetry::strings;
use super::{ClaimProcedure, DetectError, field, opt_str, read};
use crate::sensors::Named;

const PROCEDURE_ID: &str = "procedure_id";

/// A procedure that a claim may name.
pub(super) struct Claimable {
    concept_id: String,
    title: Option<String>,
    definition_hash: String,
}

impl Claimable {
    /// The edge that ties a claim to the procedure, as it is defined now.
    pub(super) fn edge(&self) -> BeliefEdge {
        BeliefEdge {
            relation: "claim-procedure".into(),
            players: vec![(
                "claimed-procedure".into(),
                GraphValue::from(self.concept_id.as_str()),
            )],
            attrs: vec![(
                "procedure-hash".into(),
                GraphValue::from(self.definition_hash.as_str()),
            )],
        }
    }

    /// The procedure as a claim that was just tied to it shows it.
    pub(super) fn shown(&self) -> ClaimProcedure {
        ClaimProcedure {
            concept_id: self.concept_id.clone(),
            title: self.title.clone(),
            retired: false,
            definition_changed: false,
        }
    }
}

/// The fetch entry of the procedure that belief `$b` names, as the procedure is now.
pub(super) const PROCEDURE_FETCH: &str = "\"procedures\": [ \
       match $cp isa claim-procedure, links (procedure-claim: $b, claimed-procedure: $p), \
             has procedure-hash $ph; \
       fetch { \"concept_id\": $p.concept-id, \"title\": $p.title, \
               \"retired_at\": $p.retired-at, \"claimed_hash\": $ph, \
               \"definition_hash\": $p.definition-hash }; ]";

/// The procedure in a claim's `row`, fetched with [`PROCEDURE_FETCH`]. More than one is
/// `Malformed`, since a claim names at most one.
pub(super) fn claim_procedure(row: &Value) -> Result<Option<ClaimProcedure>, DetectError> {
    let procedure = match list(row, "procedures")? {
        [] => return Ok(None),
        [procedure] => procedure,
        several => {
            return Err(DetectError::Malformed(format!(
                "a claim names {} procedures, not one: {row}",
                several.len()
            )));
        }
    };
    named_procedure(procedure).map(Some)
}

/// The procedure in a `row` that names its columns as [`PROCEDURE_FETCH`] does.
pub(super) fn named_procedure(row: &Value) -> Result<ClaimProcedure, DetectError> {
    let retired = !row["retired_at"].is_null();
    Ok(ClaimProcedure {
        concept_id: field(row, "concept_id")?,
        title: opt_str(row, "title").filter(|_| !retired),
        retired,
        definition_changed: field(row, "claimed_hash")? != field(row, "definition_hash")?,
    })
}

/// The refusal to make the claim `belief_id`, which names `current`, name another procedure.
pub(super) fn swap_refusal(belief_id: &str, current: &ClaimProcedure) -> DetectError {
    DetectError::invalid(
        PROCEDURE_ID,
        format!(
            "claim '{belief_id}' names procedure '{}', and a revision cannot change it; end \
             this claim and make a new one",
            current.concept_id
        ),
    )
}

/// A technique that a procedure is linked to, under the id it has or had.
pub(super) struct LinkedTechnique {
    pub(super) attack_id: Option<String>,
    pub(super) retired_attack_id: Option<String>,
}

/// A procedure whose file is in its bundle, as it is defined now.
pub(super) struct Usable {
    pub(super) concept_id: String,
    pub(super) title: Option<String>,
    status: String,
    pub(super) definition_hash: String,
    pub(super) platforms: BTreeSet<String>,
    /// The log sources that can show it, by name.
    pub(super) visible_in: Vec<Named>,
    pub(super) techniques: Vec<LinkedTechnique>,
}

impl Usable {
    /// The refusal of this procedure, because of what `why` says of it.
    pub(super) fn refusal(&self, why: impl std::fmt::Display) -> DetectError {
        refusal(&self.concept_id, why)
    }

    /// The procedure, refused when it is a draft or deprecated.
    pub(super) fn accepted(self) -> Result<Usable, DetectError> {
        match self.status.trim().to_ascii_lowercase().as_str() {
            "draft" => Err(self.refusal("is a draft, which nobody has accepted yet")),
            "deprecated" => {
                Err(self.refusal("is deprecated; name the one that replaces it, if any"))
            }
            _ => Ok(self),
        }
    }
}

fn refusal(id: &str, why: impl std::fmt::Display) -> DetectError {
    DetectError::invalid(PROCEDURE_ID, format!("procedure '{id}' {why}"))
}

pub(super) fn no_procedure(id: &str) -> DetectError {
    DetectError::NotFound {
        resource: "procedure".into(),
        id: id.to_string(),
        message: format!(
            "no procedure '{id}' has its file in a synced bundle; a procedure is a document of type \
             attack-procedure, synced with cyber enabled"
        ),
    }
}

/// The procedure `id`. Refuses one that is absent or retired.
pub(super) async fn usable(graph: &dyn GraphReader, id: &str) -> Result<Usable, DetectError> {
    let rows = read(
        graph,
        "given $id: string; \
         match $p isa attack-procedure, has concept-id $pid; $pid == $id; \
         fetch { \
           \"concept_id\": $pid, \"title\": $p.title, \"status\": $p.okf-status, \
           \"definition_hash\": $p.definition-hash, \"retired_at\": $p.retired-at, \
           \"platforms\": [ $p.platform ], \"log_sources\": [ $p.log-source-name ], \
           \"techniques\": [ \
             match $l isa procedure-of, links (procedure: $p, technique: $t); \
             fetch { \"attack_id\": $t.attack-id, \"retired\": $t.retired-attack-id }; \
           ] \
         };",
        &["id"],
        &[id],
    )
    .await?;
    let Some(row) = rows.first() else {
        return Err(no_procedure(id));
    };
    if !row["retired_at"].is_null() {
        return Err(refusal(id, "is retired: its file is gone from its bundle"));
    }
    let mut visible_in: Vec<Named> = strings(row, "log_sources")
        .map_err(DetectError::Malformed)?
        .into_iter()
        .map(Named::from)
        .collect();
    visible_in.sort_by(|a, b| a.name.cmp(&b.name));
    let techniques = list(row, "techniques")?.iter();
    Ok(Usable {
        concept_id: field(row, "concept_id")?,
        title: opt_str(row, "title"),
        status: opt_str(row, "status").unwrap_or_default(),
        definition_hash: field(row, "definition_hash")?,
        platforms: strings(row, "platforms")
            .map_err(DetectError::Malformed)?
            .into_iter()
            .collect(),
        visible_in,
        techniques: techniques
            .map(|t| LinkedTechnique {
                attack_id: opt_str(t, "attack_id"),
                retired_attack_id: opt_str(t, "retired"),
            })
            .collect(),
    })
}

/// The procedure `id`, for a claim on the live technique `technique_id` to name. Refuses one
/// that is absent, retired, a draft or deprecated, and one whose file does not list the
/// technique itself.
pub(super) async fn claimable(
    graph: &dyn GraphReader,
    id: &str,
    technique_id: &str,
) -> Result<Claimable, DetectError> {
    let procedure = usable(graph, id).await?.accepted()?;
    let mut techniques: Vec<&str> = procedure
        .techniques
        .iter()
        .filter_map(|t| t.attack_id.as_deref())
        .collect();
    if !techniques.contains(&technique_id) {
        techniques.sort_unstable();
        let linked = if techniques.is_empty() {
            "none".to_string()
        } else {
            format!("'{}'", techniques.join("', '"))
        };
        return Err(procedure.refusal(format!(
            "is not linked to technique '{technique_id}'; it is linked to {linked}. If its file \
             lists '{technique_id}', sync its bundle again"
        )));
    }
    Ok(Claimable {
        concept_id: procedure.concept_id,
        title: procedure.title,
        definition_hash: procedure.definition_hash,
    })
}
