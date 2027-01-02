//! What is held here for a technique, whoever names it: the claims on it, the telemetry that
//! can show it and the procedures tied to it.
//!
//! It is joined from the parts of the other reads: the procedures with their claims and
//! findings ([`StoredProcedures`]), the telemetry evaluation and the matrix's [`roll_up`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use super::catalog::cut_chars;
use super::detections::check_status;
use super::matrix::{LiveTechnique, claim_order, coverage_notes, roll_up};
use super::neighborhood::{ConceptTitle, titles};
use super::procedures_read::StoredProcedures;
use super::related::{Family, shown_name};
use super::request::MAX_NAME_CHARS;
use super::telemetry::{PairTelemetry, PlatformStatus, declared_platforms, telemetry};
use super::{
    CellStatus, DetectError, HeldTechnique, Pair, PlatformCheck, RelatedProcedure,
    RelatedTechnique, RuleRef, ThreatClaim, ThreatProcedure, has_detection_strategies,
};

const NO_STRATEGIES: &str = "the synced ATT&CK has no detection strategies (v18 or later has them), \
     so no sensor can be judged and every claimed technique is unassessed";

/// The most rules, and the most procedures, that a related technique shows.
const MAX_RELATED_HELD: usize = 10;

/// Said when a reply has `related_techniques`.
pub(super) const NOT_THE_ONE_IN_THE_ROW: &str = "a technique in `related_techniques` is the \
     parent or a sub-technique of the one in the row, not that one; what is held for it does \
     not count for the row";

/// What is held for some techniques at a point.
pub(super) struct Held<'a> {
    family: &'a Family,
    stored: StoredProcedures,
    /// Indices into `stored.rows()` tied to each technique, by technique concept id, sorted.
    procedures_by_technique: HashMap<String, Vec<usize>>,
    /// By the technique's concept id, strongest first.
    claims: BTreeMap<String, Vec<ThreatClaim>>,
    judged: BTreeMap<Pair, PairTelemetry>,
    /// The platforms that a sensor file declares.
    declared: BTreeSet<String>,
    /// The titles of the rules that claim one of the techniques or a related one, by concept id.
    rules: BTreeMap<String, ConceptTitle>,
    has_strategies: bool,
}

impl<'a> Held<'a> {
    /// What is held for `techniques`, by concept id, and for those related to them, with the
    /// claims and findings holding at `point` that `actor` may see.
    pub async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        point: &BitemporalPoint,
        family: &'a Family,
        techniques: &BTreeSet<String>,
    ) -> Result<Held<'a>, DetectError> {
        let (declared, has_strategies, stored) = tokio::try_join!(
            declared_platforms(graph),
            has_detection_strategies(graph),
            StoredProcedures::read(graph, actor, point),
        )?;
        let procedures_by_technique = index_procedures(&stored, family);
        let claims = claims_by_technique(&stored);
        // A related technique without a claim is undetected, whatever the sensors show.
        let related = techniques.iter().flat_map(|t| family.related(t));
        let related = related
            .map(|(_, t)| &t.concept_id)
            .filter(|t| claims.contains_key(*t));
        let judged: BTreeSet<&String> = techniques.iter().chain(related).collect();
        let pairs: BTreeSet<Pair> = judged
            .iter()
            .flat_map(|t| declared.iter().map(|p| (t.to_string(), p.clone())))
            .collect();
        let claimed = judged.iter().filter_map(|t| claims.get(*t)).flatten();
        let rules: BTreeSet<&String> = claimed.map(|c| &c.claim.logic_id).collect();
        let (judged, rules) = tokio::try_join!(
            telemetry(graph, &pairs, &declared),
            titles(graph, rules.into_iter()),
        )?;
        Ok(Held {
            family,
            rules,
            claims,
            stored,
            procedures_by_technique,
            judged,
            declared,
            has_strategies,
        })
    }

    /// Indices into `self.stored.rows()` tied to technique `concept_id`, sorted.
    fn tied_indices(&self, concept_id: &str) -> &[usize] {
        self.procedures_by_technique
            .get(concept_id)
            .map_or(&[], Vec::as_slice)
    }

    /// `technique` with what is held for it.
    pub fn technique(&self, technique: &LiveTechnique) -> HeldTechnique {
        let claims = self.claims.get(&technique.concept_id).cloned();
        let claims = claims.unwrap_or_default();
        let on = self.statuses(&technique.concept_id);
        let rows = self.stored.rows();
        HeldTechnique {
            status: status(&claims, &on),
            procedures: self
                .tied_indices(&technique.concept_id)
                .iter()
                .map(|&i| rows[i].concept_id.clone())
                .collect(),
            telemetry: on
                .into_iter()
                .filter(|(p, s)| {
                    technique.platforms.contains(*p) || *s != PlatformStatus::Unassessed
                })
                .map(|(p, s)| PlatformCheck {
                    platform: p.clone(),
                    status: check_status(s),
                })
                .collect(),
            parent: self.family.parent(&technique.concept_id).map(String::from),
            concept_id: technique.concept_id.clone(),
            attack_id: technique.attack_id.clone(),
            name: shown_name(technique),
            claims,
        }
    }

    /// The parent and the sub-techniques of the technique `id`, each with what is held for it,
    /// also when that is nothing.
    pub fn related(&self, id: &str) -> Result<Vec<RelatedTechnique>, DetectError> {
        let rows = self.stored.rows();
        let all = self.family.related(id).into_iter();
        all.map(|(relation, technique)| {
            let claims = self.claims.get(&technique.concept_id);
            let claims = claims.map_or(&[][..], Vec::as_slice);
            let mut seen = BTreeSet::new();
            let mut rules: Vec<&str> = claims.iter().map(|c| c.claim.logic_id.as_str()).collect();
            rules.retain(|rule| seen.insert(*rule));
            let shown = rules.iter().take(MAX_RELATED_HELD);
            let tied = self.tied_indices(&technique.concept_id);
            Ok(RelatedTechnique {
                concept_id: technique.concept_id.clone(),
                attack_id: technique.attack_id.clone(),
                name: shown_name(technique),
                relation,
                status: status(claims, &self.statuses(&technique.concept_id)),
                rules: shown.map(|id| self.rule(id)).collect::<Result<_, _>>()?,
                rules_more: rules.len().saturating_sub(MAX_RELATED_HELD),
                procedures: tied
                    .iter()
                    .take(MAX_RELATED_HELD)
                    .map(|&i| {
                        let p = &rows[i];
                        RelatedProcedure {
                            concept_id: p.concept_id.clone(),
                            title: p.title.as_deref().map(|t| cut_chars(t, MAX_NAME_CHARS)),
                            status: p.status.clone(),
                            retired: p.retired,
                        }
                    })
                    .collect(),
                procedures_more: tied.len().saturating_sub(MAX_RELATED_HELD),
            })
        })
        .collect()
    }

    /// The status of the telemetry of the technique `id` on each declared platform.
    fn statuses(&self, id: &str) -> Vec<(&String, PlatformStatus)> {
        let declared = self.declared.iter();
        declared
            .map(|p| (p, status_on(&self.judged, id, p)))
            .collect()
    }

    /// The rules that claim one of the `listed` techniques, by concept id.
    pub fn rules(&self, listed: &[&HeldTechnique]) -> Result<Vec<RuleRef>, DetectError> {
        let claims = listed.iter().flat_map(|t| &t.claims);
        let ids: BTreeSet<&String> = claims.map(|c| &c.claim.logic_id).collect();
        ids.into_iter().map(|id| self.rule(id)).collect()
    }

    fn rule(&self, id: &str) -> Result<RuleRef, DetectError> {
        let rule = self
            .rules
            .get(id)
            .ok_or_else(|| DetectError::Malformed(format!("the rule '{id}' has no concept row")))?;
        Ok(RuleRef {
            concept_id: id.into(),
            title: rule.title.as_deref().map(|t| cut_chars(t, MAX_NAME_CHARS)),
        })
    }

    /// The procedures tied to one of the `listed` techniques, by concept id.
    pub fn procedures(&self, listed: &[&HeldTechnique]) -> Vec<ThreatProcedure> {
        let tied: BTreeSet<&String> = listed.iter().flat_map(|t| &t.procedures).collect();
        let rows = self.stored.rows().iter();
        rows.filter(|p| tied.contains(&p.concept_id))
            .map(|p| ThreatProcedure {
                concept_id: p.concept_id.clone(),
                title: p.title.as_deref().map(|t| cut_chars(t, MAX_NAME_CHARS)),
                status: p.status.clone(),
                retired: p.retired,
                platforms: p.platforms.clone(),
                log_sources: p.log_sources.clone(),
                latest_findings: p.latest_findings.clone(),
            })
            .collect()
    }

    /// What limits the coverage of a reply that lists techniques.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = coverage_notes(None, &self.declared, None);
        if !self.has_strategies {
            notes.push(NO_STRATEGIES.into());
        }
        notes
    }
}

/// The status of a technique with `claims` whose telemetry is as `on` says.
fn status(claims: &[ThreatClaim], on: &[(&String, PlatformStatus)]) -> CellStatus {
    if claims.is_empty() {
        CellStatus::Undetected
    } else {
        roll_up(on.iter().map(|(_, status)| *status))
    }
}

/// The status of a technique's telemetry on `platform`.
fn status_on(
    judged: &BTreeMap<Pair, PairTelemetry>,
    technique: &str,
    platform: &str,
) -> PlatformStatus {
    judged
        .get(&(technique.to_string(), platform.to_string()))
        .map_or(PlatformStatus::Unassessed, |t| t.status)
}

/// Every claim, by its technique's concept id, strongest first.
fn claims_by_technique(stored: &StoredProcedures) -> BTreeMap<String, Vec<ThreatClaim>> {
    let mut claims: BTreeMap<String, Vec<ThreatClaim>> = BTreeMap::new();
    for (technique, claim) in &stored.unspecified {
        claims
            .entry(technique.clone())
            .or_default()
            .push(ThreatClaim {
                claim: claim.clone(),
                procedure: None,
                definition_changed: None,
            });
    }
    for procedure in stored.rows() {
        for on in &procedure.claims {
            let technique = on.technique.concept_id.clone();
            claims.entry(technique).or_default().push(ThreatClaim {
                claim: on.claim.clone(),
                procedure: Some(procedure.concept_id.clone()),
                definition_changed: Some(on.definition_changed),
            });
        }
    }
    for on in claims.values_mut() {
        on.sort_by(|a, b| claim_order(&a.claim, &b.claim));
    }
    claims
}

/// Indices into `stored.rows()` tied to each technique, by technique concept id, sorted and
/// deduplicated (preserving `stored.rows()` concept-id order).
fn index_procedures(stored: &StoredProcedures, family: &Family) -> HashMap<String, Vec<usize>> {
    let mut by_technique: HashMap<String, Vec<usize>> = HashMap::new();
    let mut row_idx: HashMap<&str, usize> = HashMap::with_capacity(stored.rows().len());
    for (idx, row) in stored.rows().iter().enumerate() {
        row_idx.insert(row.concept_id.as_str(), idx);
        for t in &row.techniques {
            by_technique
                .entry(t.concept_id.clone())
                .or_default()
                .push(idx);
        }
        for c in &row.claims {
            by_technique
                .entry(c.technique.concept_id.clone())
                .or_default()
                .push(idx);
        }
    }
    if !stored.found_on().is_empty() {
        let mut by_attack_id: HashMap<&str, Vec<&str>> = HashMap::new();
        for t in family.techniques() {
            let attack_id = t.attack_id.as_deref().unwrap_or_default();
            by_attack_id
                .entry(attack_id)
                .or_default()
                .push(t.concept_id.as_str());
        }
        for (attack_id, proc_ids) in stored.found_on() {
            let Some(concept_ids) = by_attack_id.get(attack_id.as_str()) else {
                continue;
            };
            for proc_id in proc_ids {
                if let Some(&idx) = row_idx.get(proc_id.as_str()) {
                    for &concept_id in concept_ids {
                        by_technique
                            .entry(concept_id.to_string())
                            .or_default()
                            .push(idx);
                    }
                }
            }
        }
    }
    for indices in by_technique.values_mut() {
        indices.sort_unstable();
        indices.dedup();
    }
    by_technique
}
