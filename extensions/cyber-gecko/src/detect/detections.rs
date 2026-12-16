//! The Detection Rules workbench: every detection rule with its status, claims and
//! precision at a bitemporal point, and one rule in full, composed host-side from
//! batched reads.

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDateTime;
use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{
    ActorId, BitemporalPoint, DateTime, DerivationMethod, Entrenchment, GraphReader, GraphValue,
    Visibility,
};
use serde_json::Value;

use super::matrix::{NO_SENSOR_FILE, roll_up};
use super::telemetry::{self, AnalyticCheck, PairTelemetry, PlatformStatus, RequirementStatus};
use super::{
    ActiveClaim, AnalyticReport, CellStatus, DetectError, DetectionBasis, DetectionDetail,
    DetectionVerdict, Detections, Disposition, EndReason, EndedClaim, Pair, PlatformCheckStatus,
    PlatformTelemetry, PrecisionWindow, ReferenceBasis, RequirementMet, RequirementReport,
    RuleClaimCell, RuleStatus, RuleSummary, SensorRef, TechniqueBrief, TechniqueRef,
    TechniqueTelemetry, entrenchment, field, is_human_verified, live, live_replacements, opt_str,
    parse_verdict, rule_precision,
};

/// The most verdicts a rule's detail lists.
pub const MAX_DISPOSITIONS: usize = 100;
/// The most ended claims a rule's detail lists.
pub const MAX_ENDED_CLAIMS: usize = 100;

/// The note when no live technique is stored.
const NO_ATTACK: &str =
    "no ATT&CK techniques are synced; sync a STIX bundle to judge the rules' telemetry";

/// The plain documents tagged `detection` that are not playbooks.
const TAGGED_RULES: &str = "match $c isa! concept, has concept-id $cid, has tag $tg; \
     $tg == \"detection\"; \
     not { $c has engine $ce; }; \
     not { $c has concept-type $ct; $ct == \"playbook\"; }; \
     fetch { \"id\": $cid };";

/// Whether any live technique is stored.
fn attack_probe() -> String {
    format!(
        "match $t isa attack-pattern; {} limit 1; fetch {{ \"id\": $t.concept-id }};",
        live("t")
    )
}

/// The fetch entries of a claim's technique `$t`.
const TECHNIQUE_FETCH: &str = "\"technique_concept_id\": $t.concept-id, \
     \"attack_id\": $t.attack-id, \"name\": $t.title, \"retired\": $t.retired-attack-id, \
     \"revoked\": $t.revoked, \"deprecated\": $t.deprecated, \"retired_at\": $t.retired-at";

/// The fetch entries of belief `$b`'s owners, visibility and runs.
const BELIEF_FETCH: &str = "\"entrenchment\": $b.entrenchment, \
     \"owners\": [ match $ow isa ownership, links (owned: $b, owner: $owa); \
                   $owa has agent-id $owid; fetch { \"a\": $owid }; ], \
     \"vis\": [ match $ov isa ownership, links (owned: $b), has visibility $ovv; \
                fetch { \"v\": $ovv }; ], \
     \"runs\": [ match source-link (memory: $b, origin: $sr); $sr isa doc-run, \
                 has run-id $srid; fetch { \"r\": $srid }; ]";

/// A read's `given` declarations and values: the point's, the actor's, then extras.
struct Params {
    decls: String,
    names: Vec<String>,
    values: Vec<GraphValue>,
}

impl Params {
    fn new(point: &BitemporalPoint, actor: &ActorId) -> Params {
        let (names, values) = point.params();
        let mut p = Params {
            decls: point.given_decls().to_string(),
            names,
            values,
        };
        p.push("actor", "string", GraphValue::from(actor.0.as_str()));
        p
    }

    fn push(&mut self, name: &str, ty: &str, value: GraphValue) {
        self.decls.push_str(&format!(", ${name}: {ty}"));
        self.names.push(name.to_string());
        self.values.push(value);
    }

    async fn read(&self, graph: &dyn GraphReader, body: &str) -> Result<Vec<Value>, DetectError> {
        Ok(graph
            .read(
                &format!("given {}; {body}", self.decls),
                &self.names,
                &self.values,
            )
            .await?)
    }
}

/// Every detection rule at `point` as `actor` sees it: the plain documents tagged
/// `detection` that are not playbooks, and every concept with a visible claim or
/// verdict existing at the point; each with its status, holding claims and its
/// precision over the trailing `window` ending at the point's world time.
pub async fn detections(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    window: PrecisionWindow,
) -> Result<Detections, DetectError> {
    let cut = window.cutoff(point.valid_at())?;
    let params = Params::new(point, actor);
    let mut members: BTreeSet<String> = graph
        .read(TAGGED_RULES, &[], &[])
        .await?
        .iter()
        .map(|row| field(row, "id"))
        .collect::<Result<_, _>>()?;
    let existing_claims = params
        .read(
            graph,
            &format!(
                "match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                            detection-claim: $b); {} {} \
                       $d has concept-id $lid; \
                 select $lid; distinct; \
                 fetch {{ \"logic_id\": $lid }};",
                point.recorded_by_clause("$b", "e"),
                visible_to_actor("$b", "c", "actor")
            ),
        )
        .await?;
    for row in &existing_claims {
        members.insert(field(row, "logic_id")?);
    }
    let holding = params
        .read(
            graph,
            &format!(
                "match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                            detection-claim: $b); {} {} \
                 fetch {{ \"logic_id\": $d.concept-id, \"belief_id\": $b.concept-id, {}, \
                         \"entrenchment\": $b.entrenchment, \"confidence\": $b.confidence }};",
                point.holds_clause("$b"),
                visible_to_actor("$b", "c", "actor"),
                TECHNIQUE_FETCH
            ),
        )
        .await?;
    let mut claims: BTreeMap<String, BTreeMap<String, HoldingClaim>> = BTreeMap::new();
    for row in &holding {
        let c = HoldingClaim::parse(row)?;
        claims
            .entry(field(row, "logic_id")?)
            .or_default()
            .insert(c.cell.belief_id.clone(), c);
    }
    let existing_verdicts = params
        .read(
            graph,
            &format!(
                "match alert-disposition (dispositioned-logic: $d, disposition-belief: $b); \
                       {} {} \
                       $d has concept-id $lid; \
                 select $lid; distinct; \
                 fetch {{ \"logic_id\": $lid }};",
                point.recorded_by_clause("$b", "e"),
                visible_to_actor("$b", "c", "actor")
            ),
        )
        .await?;
    for row in &existing_verdicts {
        members.insert(field(row, "logic_id")?);
    }
    let mut windowed = Params::new(point, actor);
    windowed.push("cut", "datetime", GraphValue::Datetime(cut));
    let in_window = windowed
        .read(
            graph,
            &format!(
                "match $dl isa alert-disposition, \
                         links (dispositioned-logic: $d, disposition-belief: $b), \
                         has detection-verdict $v; {} {} \
                 fetch {{ \"logic_id\": $d.concept-id, \"belief_id\": $b.concept-id, \
                         \"verdict\": $v, \"entrenchment\": $b.entrenchment }};",
                point.held_in_window_clause("$b", "w"),
                visible_to_actor("$b", "c", "actor")
            ),
        )
        .await?;
    let mut verdicts: BTreeMap<String, BTreeMap<String, (DetectionVerdict, Option<Entrenchment>)>> =
        BTreeMap::new();
    for row in &in_window {
        verdicts.entry(field(row, "logic_id")?).or_default().insert(
            field(row, "belief_id")?,
            (parse_verdict(row)?, entrenchment(row)?),
        );
    }
    let attack = !graph.read(&attack_probe(), &[], &[]).await?.is_empty();
    let declared: Vec<String> = telemetry::declared_platforms(graph)
        .await?
        .into_iter()
        .collect();
    let pairs = live_pairs(claims.values().flat_map(|c| c.values()), &declared);
    let evaluated = telemetry::telemetry(graph, &pairs).await?;

    let rules = members
        .into_iter()
        .map(|logic| {
            let mine: Vec<&HoldingClaim> = claims
                .get(&logic)
                .map(|c| c.values().collect())
                .unwrap_or_default();
            let summary = summary(
                &mine,
                &declared,
                &evaluated,
                verdicts.get(&logic).map(|v| v.values().copied()),
            );
            (logic, summary)
        })
        .collect();
    Ok(Detections {
        basis: basis(point),
        window_seconds: window.seconds(),
        declared_platforms: declared.clone(),
        rules,
        notes: notes(attack, &declared),
    })
}

/// The rule `logic_id` in full at `point` as `actor` sees it: its holding and ended
/// claims, a telemetry checklist per live claimed technique and declared platform,
/// and its verdicts holding in the trailing `window`, the newest
/// [`MAX_DISPOSITIONS`] listed and all of them counted. An id with nothing attached
/// is unmapped with empty lists; whether the concept exists is the caller's check.
pub async fn detection(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    window: PrecisionWindow,
    logic_id: &str,
) -> Result<DetectionDetail, DetectError> {
    let cut = window.cutoff(point.valid_at())?;
    let mut params = Params::new(point, actor);
    params.push("l", "string", GraphValue::from(logic_id));
    let on_logic = "match $d isa concept, has concept-id $dcid; $dcid == $l; \
                    technique-detection (detecting-logic: $d, detected-technique: $t, \
                                         detection-claim: $b);";
    let active_rows = params
        .read(
            graph,
            &format!(
                "{on_logic} {} {} \
                 fetch {{ \"belief_id\": $b.concept-id, \"valid_from\": $hwa_vf, {}, \
                         \"confidence\": $b.confidence, {}, \
                         \"methods\": [ match $dv isa derivation, links (derived: $b), \
                                        has derivation-method $dm; fetch {{ \"m\": $dm }}; ] }};",
                point.held_at_clause("$b", "a"),
                visible_to_actor("$b", "c", "actor"),
                TECHNIQUE_FETCH,
                BELIEF_FETCH
            ),
        )
        .await?;
    let edge_bound = |var: &str| match point {
        BitemporalPoint::AsRecorded { .. } => format!(" {var} <= $pt_tt;"),
        _ => String::new(),
    };
    let ended_rows = params
        .read(
            graph,
            &format!(
                "{on_logic} {} not {{ {} }}; {} \
                 fetch {{ \"belief_id\": $b.concept-id, {}, \
                         \"confidence\": $b.confidence, {}, \
                         \"rows\": [ match $iv isa belief-validity, links (subject: $b), \
                                       has valid-from $ivf, has recorded-from $irf; \
                                     fetch {{ \"vf\": $ivf, \"vt\": $iv.valid-to, \
                                             \"rf\": $irf, \"rt\": $iv.recorded-to }}; ], \
                         \"ret\": [ match $rx isa retraction, links (retracted: $b), \
                                      has created-at $rxa;{} fetch {{ \"at\": $rxa }}; ], \
                         \"sup\": [ match $sx isa supersession, links (superseded: $b), \
                                      has created-at $sxa;{} fetch {{ \"at\": $sxa }}; ] }};",
                point.recorded_by_clause("$b", "e"),
                point.holds_clause("$b"),
                visible_to_actor("$b", "c", "actor"),
                TECHNIQUE_FETCH,
                BELIEF_FETCH,
                edge_bound("$rxa"),
                edge_bound("$sxa")
            ),
        )
        .await?;

    let mut active: BTreeMap<String, ActiveClaim> = BTreeMap::new();
    for row in &active_rows {
        let claim = active_claim(row)?;
        match active.get(&claim.belief_id) {
            Some(kept) if kept.valid_from >= claim.valid_from => {}
            _ => {
                active.insert(claim.belief_id.clone(), claim);
            }
        }
    }
    let mut ended: BTreeMap<String, EndedClaim> = BTreeMap::new();
    for row in &ended_rows {
        let claim = ended_claim(row, point)?;
        ended.insert(claim.belief_id.clone(), claim);
    }

    let dead: BTreeSet<String> = active
        .values()
        .map(|c| &c.technique)
        .chain(ended.values().map(|c| &c.technique))
        .filter(|t| !t.live)
        .map(|t| t.concept_id.clone())
        .collect();
    let replacements = if dead.is_empty() {
        BTreeMap::new()
    } else {
        live_replacements(graph, &dead, "attack-pattern").await?
    };
    for t in active
        .values_mut()
        .map(|c| &mut c.technique)
        .chain(ended.values_mut().map(|c| &mut c.technique))
    {
        t.replaced_by = replacements.get(&t.concept_id).cloned();
    }

    let attack = !graph.read(&attack_probe(), &[], &[]).await?.is_empty();
    let declared: Vec<String> = telemetry::declared_platforms(graph)
        .await?
        .into_iter()
        .collect();
    let live_techniques: BTreeSet<String> = active
        .values()
        .filter(|c| c.technique.live)
        .map(|c| c.technique.concept_id.clone())
        .collect();
    let pairs: BTreeSet<Pair> = live_techniques
        .iter()
        .flat_map(|t| declared.iter().map(move |p| (t.clone(), p.clone())))
        .collect();
    let (evaluated, titles) = telemetry::telemetry_with_titles(graph, &pairs).await?;
    let checklists = live_techniques
        .iter()
        .map(|t| TechniqueTelemetry {
            technique: t.clone(),
            platforms: declared
                .iter()
                .map(|p| platform_telemetry(p, evaluated.get(&(t.clone(), p.clone())), &titles))
                .collect(),
        })
        .collect();

    let mut claims: Vec<ActiveClaim> = active.into_values().collect();
    claims.sort_by(|a, b| {
        rule_claim_order(
            (
                a.entrenchment,
                a.confidence,
                a.technique.concept_id.as_str(),
                a.belief_id.as_str(),
            ),
            (
                b.entrenchment,
                b.confidence,
                b.technique.concept_id.as_str(),
                b.belief_id.as_str(),
            ),
        )
    });
    let status = rule_status(claims.iter().map(|c| &c.technique), &declared, &evaluated);

    let mut ended: Vec<EndedClaim> = ended.into_values().collect();
    ended.sort_by(|a, b| {
        desc_none_last(a.ended_recorded_at, b.ended_recorded_at)
            .then_with(|| desc_none_last(a.valid_to, b.valid_to))
            .then_with(|| b.belief_id.cmp(&a.belief_id))
    });
    let ended_claims_total = ended.len() as u64;
    ended.truncate(MAX_ENDED_CLAIMS);

    let mut windowed = Params::new(point, actor);
    windowed.push("l", "string", GraphValue::from(logic_id));
    windowed.push("cut", "datetime", GraphValue::Datetime(cut));
    let step1 = windowed
        .read(
            graph,
            &format!(
                "match $d isa concept, has concept-id $dcid; $dcid == $l; \
                       $dl isa alert-disposition, \
                         links (dispositioned-logic: $d, disposition-belief: $b), \
                         has detection-verdict $v; {} {} \
                 fetch {{ \"belief_id\": $b.concept-id, \"verdict\": $v, \"at\": $hww_vf, \
                         \"entrenchment\": $b.entrenchment }};",
                point.held_in_window_clause("$b", "w"),
                visible_to_actor("$b", "c", "actor")
            ),
        )
        .await?;
    let mut held: BTreeMap<String, (DetectionVerdict, Option<Entrenchment>, DateTime)> =
        BTreeMap::new();
    for row in &step1 {
        let at = required_dt(row, "at")?;
        let entry = (parse_verdict(row)?, entrenchment(row)?, at);
        match held.entry(field(row, "belief_id")?) {
            Entry::Occupied(kept) if kept.get().2 >= at => {}
            Entry::Occupied(mut kept) => {
                kept.insert(entry);
            }
            Entry::Vacant(slot) => {
                slot.insert(entry);
            }
        }
    }
    let precision = rule_precision(held.values().map(|(v, e, _)| (*v, *e)));
    let mut listed: Vec<(String, DetectionVerdict, DateTime)> = held
        .into_iter()
        .map(|(id, (v, _, at))| (id, v, at))
        .collect();
    listed.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
    let dispositions_total = listed.len() as u64;
    listed.truncate(MAX_DISPOSITIONS);
    let dispositions = enrich(graph, actor, point, listed).await?;

    Ok(DetectionDetail {
        basis: basis(point),
        window_seconds: window.seconds(),
        declared_platforms: declared.clone(),
        status,
        claims,
        ended_claims_truncated: ended_claims_total > ended.len() as u64,
        ended_claims: ended,
        ended_claims_total,
        telemetry: checklists,
        precision,
        dispositions_truncated: dispositions_total > dispositions.len() as u64,
        dispositions,
        dispositions_total,
        notes: notes(attack, &declared),
    })
}

/// The second step of the verdict read: each kept verdict's entrenchment, owners,
/// visibility, run and visible assumptions, read for the kept ids only.
async fn enrich(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    kept: Vec<(String, DetectionVerdict, DateTime)>,
) -> Result<Vec<Disposition>, DetectError> {
    if kept.is_empty() {
        return Ok(Vec::new());
    }
    let mut decls = "$actor: string".to_string();
    let mut names = vec!["actor".to_string()];
    let mut fixed = vec![GraphValue::from(actor.0.as_str())];
    let mut created_bound = String::new();
    if let Some(tt) = point.recorded_at() {
        decls.push_str(", $pt_tt: datetime");
        names.push("pt_tt".into());
        fixed.push(GraphValue::Datetime(tt));
        created_bound = " $roa <= $pt_tt;".into();
    }
    decls.push_str(", $bid: string");
    names.push("bid".into());
    let rows: Vec<Vec<GraphValue>> = kept
        .iter()
        .map(|(id, _, _)| {
            let mut row = fixed.clone();
            row.push(GraphValue::from(id.as_str()));
            row
        })
        .collect();
    let docs = graph
        .read_rows(
            &format!(
                "given {decls}; \
                 match $b isa belief, has concept-id $bcid; $bcid == $bid; \
                 fetch {{ \"belief_id\": $bcid, {BELIEF_FETCH}, \
                         \"rests_on\": [ match $ro isa rests-on, \
                                           links (resting: $b, assumption: $as), \
                                           has created-at $roa;{created_bound} {} \
                                         $as has concept-id $asid; \
                                         fetch {{ \"id\": $asid }}; ] }};",
                visible_to_actor("$as", "r", "actor")
            ),
            &names,
            &rows,
        )
        .await?;
    let mut by_id: BTreeMap<String, &Value> = BTreeMap::new();
    for doc in &docs {
        by_id.insert(field(doc, "belief_id")?, doc);
    }
    kept.into_iter()
        .map(|(id, verdict, at)| {
            let doc = by_id.get(&id).ok_or_else(|| {
                DetectError::Malformed(format!("the verdict '{id}' has no enrichment row"))
            })?;
            let mut rests_on = sub_strings(doc, "rests_on", "id")?;
            rests_on.sort();
            rests_on.dedup();
            Ok(Disposition {
                belief_id: id,
                verdict,
                at,
                entrenchment: entrenchment(doc)?,
                visibility: visibility(doc)?,
                owners: owners(doc)?,
                run_id: run_id(doc)?,
                rests_on,
            })
        })
        .collect()
}

/// A visible claim holding at the point, as the list reads it.
struct HoldingClaim {
    cell: RuleClaimCell,
    technique: TechniqueRef,
}

impl HoldingClaim {
    fn parse(row: &Value) -> Result<HoldingClaim, DetectError> {
        let technique = technique(row)?;
        Ok(HoldingClaim {
            cell: RuleClaimCell {
                belief_id: field(row, "belief_id")?,
                technique: technique.concept_id.clone(),
                entrenchment: entrenchment(row)?,
                confidence: opt_f64(row, "confidence")?,
            },
            technique,
        })
    }
}

/// The (live technique, declared platform) pairs of `claims`.
fn live_pairs<'a>(
    claims: impl Iterator<Item = &'a HoldingClaim>,
    declared: &[String],
) -> BTreeSet<Pair> {
    claims
        .filter(|c| c.technique.live)
        .flat_map(|c| {
            declared
                .iter()
                .map(move |p| (c.technique.concept_id.clone(), p.clone()))
        })
        .collect()
}

/// A rule's list entry from its holding claims and the verdicts in the window.
fn summary(
    claims: &[&HoldingClaim],
    declared: &[String],
    evaluated: &BTreeMap<Pair, PairTelemetry>,
    verdicts: Option<impl Iterator<Item = (DetectionVerdict, Option<Entrenchment>)>>,
) -> RuleSummary {
    let mut cells: Vec<&RuleClaimCell> = claims.iter().map(|c| &c.cell).collect();
    cells.sort_by(|a, b| {
        rule_claim_order(
            (
                a.entrenchment,
                a.confidence,
                a.technique.as_str(),
                a.belief_id.as_str(),
            ),
            (
                b.entrenchment,
                b.confidence,
                b.technique.as_str(),
                b.belief_id.as_str(),
            ),
        )
    });
    let techniques: BTreeMap<&str, Option<String>> = claims
        .iter()
        .map(|c| {
            (
                c.technique.concept_id.as_str(),
                c.technique.attack_id.clone(),
            )
        })
        .collect();
    RuleSummary {
        status: rule_status(claims.iter().map(|c| &c.technique), declared, evaluated),
        techniques: techniques
            .into_iter()
            .map(|(concept_id, attack_id)| TechniqueBrief {
                concept_id: concept_id.to_string(),
                attack_id,
            })
            .collect(),
        claim_count: u32::try_from(claims.len()).unwrap_or(u32::MAX),
        strongest: cells.first().map(|c| (*c).clone()),
        human_verified: cells.iter().any(|c| is_human_verified(c.entrenchment)),
        precision: verdicts.map(rule_precision).unwrap_or_default(),
    }
}

/// Unmapped with no holding claim; else the roll-up over every claimed technique on
/// every declared platform, a technique that is not live counting as unassessed.
fn rule_status<'a>(
    techniques: impl Iterator<Item = &'a TechniqueRef>,
    declared: &[String],
    evaluated: &BTreeMap<Pair, PairTelemetry>,
) -> RuleStatus {
    let mut techniques = techniques.peekable();
    if techniques.peek().is_none() {
        return RuleStatus::Unmapped;
    }
    let statuses = techniques.flat_map(|t| {
        declared.iter().map(move |p| {
            if t.live {
                evaluated
                    .get(&(t.concept_id.clone(), p.clone()))
                    .map_or(PlatformStatus::Unassessed, |v| v.status)
            } else {
                PlatformStatus::Unassessed
            }
        })
    });
    match roll_up(statuses) {
        CellStatus::Covered => RuleStatus::Covered,
        CellStatus::Blind => RuleStatus::Blind,
        CellStatus::Unassessed | CellStatus::Undetected => RuleStatus::Unassessed,
    }
}

/// Strongest first: by entrenchment strength (none below `llm`), then higher
/// confidence (none last), then technique concept id, then belief id.
fn rule_claim_order(
    a: (Option<Entrenchment>, Option<f64>, &str, &str),
    b: (Option<Entrenchment>, Option<f64>, &str, &str),
) -> Ordering {
    let strength = |e: Option<Entrenchment>| e.map_or(-1, |e| i16::from(e.strength()));
    strength(b.0)
        .cmp(&strength(a.0))
        .then_with(|| match (a.1, b.1) {
            (Some(x), Some(y)) => y.total_cmp(&x),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        })
        .then_with(|| a.2.cmp(b.2))
        .then_with(|| a.3.cmp(b.3))
}

/// Descending, with `None` after every value.
fn desc_none_last(a: Option<DateTime>, b: Option<DateTime>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn basis(point: &BitemporalPoint) -> DetectionBasis {
    DetectionBasis {
        claims: point.basis(),
        verdicts: point.basis(),
        documents: ReferenceBasis::Current,
        attack: ReferenceBasis::Current,
        sensors: ReferenceBasis::Current,
    }
}

fn notes(attack: bool, declared: &[String]) -> Vec<String> {
    if !attack {
        vec![NO_ATTACK.to_string()]
    } else if declared.is_empty() {
        vec![NO_SENSOR_FILE.to_string()]
    } else {
        Vec::new()
    }
}

fn check_status(status: PlatformStatus) -> PlatformCheckStatus {
    match status {
        PlatformStatus::Covered => PlatformCheckStatus::Covered,
        PlatformStatus::Blind => PlatformCheckStatus::Blind,
        PlatformStatus::Unassessed => PlatformCheckStatus::Unassessed,
    }
}

/// One platform's checklist from its evaluation (none is unassessed).
fn platform_telemetry(
    platform: &str,
    evaluated: Option<&PairTelemetry>,
    titles: &BTreeMap<String, Option<String>>,
) -> PlatformTelemetry {
    let sensors = |ids: &[String]| -> Vec<SensorRef> {
        ids.iter()
            .map(|id| SensorRef {
                concept_id: id.clone(),
                title: titles.get(id).cloned().flatten(),
            })
            .collect()
    };
    let analytic = |a: &AnalyticCheck| AnalyticReport {
        analytic: a.analytic.clone(),
        concept_id: a.concept_id.clone(),
        status: if a.covered() {
            PlatformCheckStatus::Covered
        } else {
            PlatformCheckStatus::Blind
        },
        requirements: a
            .requirements
            .iter()
            .map(|r| RequirementReport {
                name: r.name.clone(),
                key: r.key.clone(),
                channels: r.channels.clone(),
                component: r.component.clone(),
                component_key: r.component_key.clone(),
                met_by: match &r.status {
                    RequirementStatus::CollectedByLogSource { sensors: ids } => {
                        RequirementMet::CollectedByLogSource {
                            sensors: sensors(ids),
                        }
                    }
                    RequirementStatus::CoveredByFallback { sensors: ids } => {
                        RequirementMet::CoveredByFallback {
                            sensors: sensors(ids),
                        }
                    }
                    RequirementStatus::Missing => RequirementMet::Missing,
                },
            })
            .collect(),
    };
    PlatformTelemetry {
        platform: platform.to_string(),
        status: check_status(evaluated.map_or(PlatformStatus::Unassessed, |e| e.status)),
        analytics: evaluated
            .map(|e| e.analytics.iter().map(analytic).collect())
            .unwrap_or_default(),
    }
}

/// One `belief-validity` row of a belief.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Interval {
    vf: DateTime,
    vt: Option<DateTime>,
    rf: DateTime,
    rt: Option<DateTime>,
}

/// The row an ended claim reports: among the rows the point can see (recorded by its
/// recorded time, not zero-width), the open ones first, preferring one starting at
/// or before the point, then the latest start, then the latest recording; with none
/// open, the latest recorded row.
fn reference_row(rows: &[Interval], point: &BitemporalPoint) -> Option<Interval> {
    let tt = point.recorded_at();
    let seen: Vec<Interval> = rows
        .iter()
        .copied()
        .filter(|r| tt.is_none_or(|tt| r.rf <= tt))
        .filter(|r| r.rt != Some(r.rf))
        .collect();
    let open = |r: &Interval| match (r.rt, tt) {
        (None, _) => true,
        (Some(rt), Some(tt)) => rt > tt,
        (Some(_), None) => false,
    };
    let vt = point.valid_at();
    seen.iter()
        .copied()
        .filter(open)
        .max_by_key(|r| (r.vf <= vt, r.vf, r.rf))
        .or_else(|| seen.iter().copied().max_by_key(|r| (r.rf, r.vf)))
}

/// Why a claim ended, from its retraction and supersession stamps the point can
/// see: the earlier edge, a supersession on a tie, else expiry; with the edge's time.
fn end_reason(retracted: &[DateTime], superseded: &[DateTime]) -> (EndReason, Option<DateTime>) {
    let r = retracted.iter().min().copied();
    let s = superseded.iter().min().copied();
    match (s, r) {
        (Some(s), Some(r)) if r < s => (EndReason::Retracted, Some(r)),
        (Some(s), _) => (EndReason::Superseded, Some(s)),
        (None, Some(r)) => (EndReason::Retracted, Some(r)),
        (None, None) => (EndReason::Expired, None),
    }
}

fn active_claim(row: &Value) -> Result<ActiveClaim, DetectError> {
    let mut methods = sub_strings(row, "methods", "m")?;
    methods.sort();
    let method = match methods.first() {
        None => None,
        Some(m) => Some(DerivationMethod::from_str(m).ok_or_else(|| {
            DetectError::Malformed(format!("an unknown derivation method `{m}`: {row}"))
        })?),
    };
    Ok(ActiveClaim {
        belief_id: field(row, "belief_id")?,
        technique: technique(row)?,
        entrenchment: entrenchment(row)?,
        confidence: opt_f64(row, "confidence")?,
        visibility: visibility(row)?,
        owners: owners(row)?,
        method,
        run_id: run_id(row)?,
        valid_from: required_dt(row, "valid_from")?,
    })
}

fn ended_claim(row: &Value, point: &BitemporalPoint) -> Result<EndedClaim, DetectError> {
    let rows = row
        .get("rows")
        .and_then(Value::as_array)
        .ok_or_else(|| DetectError::Malformed(format!("an ended claim has no rows: {row}")))?
        .iter()
        .map(|r| {
            Ok(Interval {
                vf: required_dt(r, "vf")?,
                vt: parse_dt(r, "vt")?,
                rf: required_dt(r, "rf")?,
                rt: parse_dt(r, "rt")?,
            })
        })
        .collect::<Result<Vec<_>, DetectError>>()?;
    let reference = reference_row(&rows, point).ok_or_else(|| {
        DetectError::Malformed(format!(
            "an ended claim has no row the point can see: {row}"
        ))
    })?;
    let (reason, ended_recorded_at) = end_reason(&sub_dts(row, "ret")?, &sub_dts(row, "sup")?);
    Ok(EndedClaim {
        belief_id: field(row, "belief_id")?,
        technique: technique(row)?,
        entrenchment: entrenchment(row)?,
        confidence: opt_f64(row, "confidence")?,
        visibility: visibility(row)?,
        owners: owners(row)?,
        run_id: run_id(row)?,
        valid_from: reference.vf,
        valid_to: reference.vt,
        reason,
        ended_recorded_at,
    })
}

fn technique(row: &Value) -> Result<TechniqueRef, DetectError> {
    let flag = |name: &str| -> Result<bool, DetectError> {
        match row.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(DetectError::Malformed(format!(
                "a claim row has a wrongly typed `{name}`: {row}"
            ))),
        }
    };
    let retired_at = parse_dt(row, "retired_at")?.is_some();
    Ok(TechniqueRef {
        concept_id: field(row, "technique_concept_id")?,
        attack_id: opt_str(row, "attack_id"),
        name: opt_str(row, "name").map(|n| n.trim().to_string()),
        live: !flag("revoked")? && !flag("deprecated")? && !retired_at,
        retired_attack_id: opt_str(row, "retired"),
        replaced_by: None,
    })
}

fn opt_f64(row: &Value, name: &str) -> Result<Option<f64>, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or_else(|| {
            DetectError::Malformed(format!("a row has a non-numeric `{name}`: {row}"))
        }),
    }
}

/// The strings `inner` of the documents in the list `key` of `row`.
fn sub_strings(row: &Value, key: &str, inner: &str) -> Result<Vec<String>, DetectError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(|d| field(d, inner)).collect(),
        Some(_) => Err(DetectError::Malformed(format!(
            "a row's `{key}` is not a list: {row}"
        ))),
    }
}

/// The datetimes `at` of the documents in the list `key` of `row`.
fn sub_dts(row: &Value, key: &str) -> Result<Vec<DateTime>, DetectError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(|d| required_dt(d, "at")).collect(),
        Some(_) => Err(DetectError::Malformed(format!(
            "a row's `{key}` is not a list: {row}"
        ))),
    }
}

fn owners(row: &Value) -> Result<Vec<String>, DetectError> {
    let mut owners = sub_strings(row, "owners", "a")?;
    owners.sort();
    owners.dedup();
    Ok(owners)
}

fn run_id(row: &Value) -> Result<Option<String>, DetectError> {
    Ok(sub_strings(row, "runs", "r")?.into_iter().min())
}

/// A belief's visibility from its ownership row; none recorded is private.
fn visibility(row: &Value) -> Result<Visibility, DetectError> {
    let values = sub_strings(row, "vis", "v")?;
    let mut widest = Visibility::Private;
    for v in &values {
        let parsed = Visibility::from_str(v)
            .ok_or_else(|| DetectError::Malformed(format!("an unknown visibility `{v}`: {row}")))?;
        if rank(parsed) > rank(widest) {
            widest = parsed;
        }
    }
    Ok(widest)
}

fn rank(v: Visibility) -> u8 {
    match v {
        Visibility::Private => 0,
        Visibility::Team => 1,
        Visibility::Shared => 2,
    }
}

/// The datetime `name` of `row` in the driver's naive-UTC form; absent or null is
/// `None`.
fn parse_dt(row: &Value, name: &str) -> Result<Option<DateTime>, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .map(|naive| Some(naive.and_utc()))
            .map_err(|_| {
                DetectError::Malformed(format!("`{name}` is not a driver datetime: {row}"))
            }),
        Some(_) => Err(DetectError::Malformed(format!(
            "`{name}` is not a driver datetime: {row}"
        ))),
    }
}

fn required_dt(row: &Value, name: &str) -> Result<DateTime, DetectError> {
    parse_dt(row, name)?
        .ok_or_else(|| DetectError::Malformed(format!("a row has no datetime `{name}`: {row}")))
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use gecko_extension_api::GraphValue;
    use serde_json::{Value, json};

    use super::super::testing::ScriptedReader;
    use super::*;
    use crate::detect::{
        EndReason, PlatformCheckStatus, RequirementMet, RuleStatus, SensorRef, VerdictCounts,
    };

    fn present() -> BitemporalPoint {
        BitemporalPoint::Present {
            now: Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap(),
        }
    }

    fn alice() -> ActorId {
        ActorId::new("alice")
    }

    /// A driver datetime `m` minutes after 2026-05-31T00:00.
    fn ts(m: u32) -> String {
        format!("2026-05-31T{:02}:{:02}:00.000000000", m / 60, m % 60)
    }

    fn claim(logic: &str, belief: &str, tech: &str, entrenchment: Value) -> Value {
        json!({
            "logic_id": logic, "belief_id": belief, "technique_concept_id": tech,
            "attack_id": "T1059.001", "name": "PowerShell", "retired": null,
            "revoked": false, "deprecated": false, "retired_at": null,
            "entrenchment": entrenchment, "confidence": 0.9,
            "valid_from": ts(0), "owners": [{ "a": "alice" }], "vis": [{ "v": "team" }],
            "runs": [], "methods": []
        })
    }

    fn probe() -> Vec<Value> {
        vec![json!({ "id": "techniques/t" })]
    }

    #[tokio::test]
    async fn membership_excludes_untagged_noise_and_keeps_claimed_concepts() {
        let graph = ScriptedReader::new(vec![
            vec![json!({ "id": "detections/a" })],
            vec![json!({ "logic_id": "playbooks/p" })],
            vec![claim("playbooks/p", "b1", "techniques/t", Value::Null)],
            vec![],
            vec![],
            probe(),
            vec![],
        ]);
        let d = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let ids: Vec<&str> = d.rules.keys().map(String::as_str).collect();
        assert_eq!(ids, ["detections/a", "playbooks/p"]);
        let tagged = &graph.calls()[0].0;
        assert!(tagged.contains("isa! concept"), "{tagged}");
        assert!(tagged.contains("not { $c has engine"), "{tagged}");
        assert!(tagged.contains("concept-type"), "{tagged}");
        assert_eq!(d.rules["playbooks/p"].status, RuleStatus::Unassessed);
        assert_eq!(d.rules["playbooks/p"].claim_count, 1);
    }

    #[tokio::test]
    async fn membership_reads_return_each_rule_once() {
        let graph = ScriptedReader::new(vec![
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            probe(),
            vec![],
        ]);
        detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let calls = graph.calls();
        for (i, what) in [(1, "claims"), (3, "verdicts")] {
            let q = &calls[i].0;
            assert!(q.contains("select $lid; distinct;"), "{what}: {q}");
        }
    }

    #[tokio::test]
    async fn an_unclaimed_rule_is_unmapped_not_unassessed() {
        let graph = ScriptedReader::new(vec![
            vec![json!({ "id": "detections/a" })],
            vec![],
            vec![],
            vec![],
            vec![],
            probe(),
            vec![json!({ "platform": "windows" })],
        ]);
        let d = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let rule = &d.rules["detections/a"];
        assert_eq!(rule.status, RuleStatus::Unmapped);
        assert_eq!(rule.claim_count, 0);
        assert!(rule.strongest.is_none());
        assert_eq!(rule.precision.totals.precision, None);
        assert_eq!(d.window_seconds, 604_800);
    }

    #[tokio::test]
    async fn a_dead_technique_claim_is_unassessed() {
        let mut dead = claim("detections/a", "b1", "techniques/old", json!("user-stated"));
        dead["revoked"] = json!(true);
        let graph = ScriptedReader::new(vec![
            vec![json!({ "id": "detections/a" })],
            vec![json!({ "logic_id": "detections/a" })],
            vec![dead],
            vec![],
            vec![],
            probe(),
            vec![json!({ "platform": "windows" })],
        ]);
        let d = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        assert_eq!(d.rules["detections/a"].status, RuleStatus::Unassessed);
        assert!(d.rules["detections/a"].human_verified);
    }

    #[tokio::test]
    async fn no_attack_probe_adds_the_note() {
        let graph =
            ScriptedReader::new(vec![vec![], vec![], vec![], vec![], vec![], vec![], vec![]]);
        let d = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        assert!(d.rules.is_empty());
        assert!(
            d.notes.first().is_some_and(|n| n.contains("no ATT&CK")),
            "{:?}",
            d.notes
        );
    }

    #[tokio::test]
    async fn the_list_counts_precision_per_rule_from_one_read() {
        let graph = ScriptedReader::new(vec![
            vec![
                json!({ "id": "detections/a" }),
                json!({ "id": "detections/b" }),
            ],
            vec![],
            vec![],
            vec![json!({ "logic_id": "detections/a" })],
            vec![
                json!({ "logic_id": "detections/a", "belief_id": "v1", "verdict": "true-positive",
                        "entrenchment": "user-stated" }),
                json!({ "logic_id": "detections/a", "belief_id": "v1", "verdict": "true-positive",
                        "entrenchment": "user-stated" }),
                json!({ "logic_id": "detections/a", "belief_id": "v2", "verdict": "false-positive",
                        "entrenchment": "llm" }),
                json!({ "logic_id": "detections/a", "belief_id": "v3", "verdict": "benign-true",
                        "entrenchment": "llm" }),
            ],
            probe(),
            vec![],
        ]);
        let d = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let p = d.rules["detections/a"].precision.totals;
        assert_eq!(
            (p.true_positives, p.false_positives, p.benign_true),
            (1, 1, 1)
        );
        assert_eq!(p.precision, Some(0.5));
        assert_eq!(d.rules["detections/b"].precision.totals.precision, None);
        let split = &d.rules["detections/a"].precision;
        assert_eq!(
            (
                split.human_verified.true_positives,
                split.human_verified.false_positives,
                split.human_verified.benign_true
            ),
            (1, 0, 0)
        );
        assert_eq!(
            (
                split.not_human_verified.true_positives,
                split.not_human_verified.false_positives,
                split.not_human_verified.benign_true
            ),
            (0, 1, 1)
        );
        let tiers: Vec<_> = split
            .by_entrenchment
            .iter()
            .map(|t| t.entrenchment)
            .collect();
        assert_eq!(
            tiers,
            [Some(Entrenchment::UserStated), Some(Entrenchment::Llm)]
        );
    }

    /// The list's replies with one verdict row in the window and no claims.
    fn list_script(verdict_row: Value) -> ScriptedReader {
        ScriptedReader::new(vec![
            vec![],
            vec![],
            vec![],
            vec![json!({ "logic_id": "detections/a" })],
            vec![verdict_row],
            probe(),
            vec![],
        ])
    }

    #[tokio::test]
    async fn the_list_refuses_an_unknown_tier() {
        let graph = list_script(json!({ "logic_id": "detections/a", "belief_id": "v1",
                                        "verdict": "true-positive", "entrenchment": "guru" }));
        let out = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT).await;
        graph.discard_rest();
        assert!(matches!(out, Err(DetectError::Malformed(_))), "{out:?}");
    }

    #[tokio::test]
    async fn the_detail_refuses_an_unknown_tier() {
        let graph = verdict_script(vec![tiered("v1", "true-positive", 1, "guru")], vec![]);
        let out = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await;
        assert!(matches!(out, Err(DetectError::Malformed(_))), "{out:?}");
    }

    #[tokio::test]
    async fn the_reads_fetch_the_verdict_belief_tier() {
        let fetch = "\"entrenchment\": $b.entrenchment";
        let list = list_script(json!({ "logic_id": "detections/a", "belief_id": "v1",
                                       "verdict": "true-positive", "entrenchment": "llm" }));
        detections(&list, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let in_window = &list.calls()[4].0;
        assert!(in_window.contains(fetch), "{in_window}");

        let detail = verdict_script(
            vec![tiered("v1", "true-positive", 1, "llm")],
            vec![enrichment("v1")],
        );
        detection(
            &detail,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        let step1 = &detail.calls()[4].0;
        assert!(step1.contains(fetch), "{step1}");
    }

    /// The detail replies with no claims: active, ended, probe, declared, then the
    /// verdicts' first step.
    fn verdict_script(step1: Vec<Value>, step2: Vec<Vec<Value>>) -> ScriptedReader {
        let mut replies = vec![vec![], vec![], probe(), vec![], step1];
        replies.extend(step2);
        ScriptedReader::new(replies)
    }

    fn verdict(id: &str, verdict: &str, m: u32) -> Value {
        json!({ "belief_id": id, "verdict": verdict, "at": ts(m) })
    }

    fn tiered(id: &str, verdict: &str, m: u32, tier: &str) -> Value {
        json!({ "belief_id": id, "verdict": verdict, "at": ts(m), "entrenchment": tier })
    }

    fn enrichment(id: &str) -> Vec<Value> {
        vec![json!({
            "belief_id": id, "entrenchment": null, "owners": [{ "a": "alice" }],
            "vis": [], "runs": [{ "r": "run-1" }], "rests_on": []
        })]
    }

    #[tokio::test]
    async fn verdicts_cap_at_100_with_precision_over_all() {
        let step1: Vec<Value> = (0..120u32)
            .map(|i| {
                let v = match i {
                    0..90 => "true-positive",
                    90..110 => "false-positive",
                    _ => "benign-true",
                };
                let tier = if i < 10 { "user-stated" } else { "llm" };
                tiered(&format!("v{i:03}"), v, i, tier)
            })
            .collect();
        let kept: Vec<String> = (20..120u32).rev().map(|i| format!("v{i:03}")).collect();
        let graph = verdict_script(step1, kept.iter().map(|id| enrichment(id)).collect());
        let d = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        assert_eq!(d.dispositions.len(), 100);
        assert_eq!(d.dispositions[0].belief_id, "v119");
        assert_eq!(d.dispositions[99].belief_id, "v020");
        assert_eq!(d.dispositions_total, 120);
        assert!(d.dispositions_truncated);
        assert_eq!(d.precision.totals.true_positives, 90);
        assert_eq!(d.precision.totals.false_positives, 20);
        assert_eq!(d.precision.totals.benign_true, 10);
        assert_eq!(d.precision.totals.precision, Some(90.0 / 110.0));
        assert_eq!(
            d.precision.human_verified,
            VerdictCounts {
                true_positives: 10,
                false_positives: 0,
                benign_true: 0,
                precision: Some(1.0),
            }
        );
        assert!(
            d.dispositions
                .iter()
                .all(|v| v.belief_id.as_str() >= "v010"),
            "no human verdict (v000–v009) is among the 100 listed"
        );
        let tiers: Vec<_> = d
            .precision
            .by_entrenchment
            .iter()
            .map(|t| t.entrenchment)
            .collect();
        assert_eq!(
            tiers,
            [Some(Entrenchment::UserStated), Some(Entrenchment::Llm)]
        );
        assert_eq!(d.dispositions[0].run_id.as_deref(), Some("run-1"));
        let calls = graph.calls();
        let step2: Vec<String> = calls[calls.len() - 100..]
            .iter()
            .map(|(_, row)| match row.last() {
                Some(GraphValue::String(id)) => id.clone(),
                other => panic!("step 2 bound {other:?}"),
            })
            .collect();
        assert_eq!(step2, kept);
    }

    #[tokio::test]
    async fn precision_is_null_with_only_benign_verdicts() {
        let graph = verdict_script(
            vec![
                verdict("v1", "benign-true", 1),
                verdict("v2", "benign-true", 2),
            ],
            vec![enrichment("v2"), enrichment("v1")],
        );
        let d = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        assert_eq!(d.precision.totals.precision, None);
        assert_eq!(d.precision.totals.benign_true, 2);
        assert_eq!(d.status, RuleStatus::Unmapped);
        assert!(!d.dispositions_truncated);
    }

    #[tokio::test]
    async fn two_claims_on_one_technique_share_one_checklist() {
        let graph = ScriptedReader::new(vec![
            vec![
                claim("detections/a", "b1", "techniques/t", json!("llm")),
                claim("detections/a", "b2", "techniques/t", json!("user-stated")),
            ],
            vec![],
            probe(),
            vec![json!({ "platform": "windows" })],
            vec![json!({
                "technique": "techniques/t", "platform": "windows",
                "analytic_concept_id": "analytics/a1", "analytic": "AN0001"
            })],
            vec![json!({
                "analytic_concept_id": "analytics/a1", "name": "WinEventLog:Security",
                "key": "wineventlog:security", "channels": ["4688"],
                "component_concept_id": "components/c1", "component": " Process Creation ",
                "component_key": "process creation"
            })],
            vec![json!({
                "concept_id": "sensors/edr", "title": "EDR", "platforms": ["windows"],
                "keys": ["wineventlog:security"], "components": []
            })],
            vec![],
        ]);
        let d = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        let ids: Vec<&str> = d.claims.iter().map(|c| c.belief_id.as_str()).collect();
        assert_eq!(ids, ["b2", "b1"]);
        assert_eq!(d.telemetry.len(), 1);
        assert_eq!(d.telemetry[0].platforms.len(), 1);
        let platform = &d.telemetry[0].platforms[0];
        assert_eq!(platform.status, PlatformCheckStatus::Covered);
        assert_eq!(platform.analytics[0].concept_id, "analytics/a1");
        assert_eq!(
            platform.analytics[0].requirements[0].met_by,
            RequirementMet::CollectedByLogSource {
                sensors: vec![SensorRef {
                    concept_id: "sensors/edr".into(),
                    title: Some("EDR".into())
                }]
            }
        );
        assert_eq!(d.status, RuleStatus::Covered);
        assert_eq!(
            d.claims[0].visibility,
            gecko_extension_api::Visibility::Team
        );
    }

    fn ended(id: &str, rows: Vec<Value>, ret: &[u32], sup: &[u32]) -> Value {
        let mut c = claim("detections/a", id, "techniques/t", json!("llm"));
        c["rows"] = Value::Array(rows);
        c["ret"] = ret.iter().map(|m| json!({ "at": ts(*m) })).collect();
        c["sup"] = sup.iter().map(|m| json!({ "at": ts(*m) })).collect();
        c
    }

    fn row(vf: u32, vt: Option<u32>, rf: u32, rt: Option<u32>) -> Value {
        json!({ "vf": ts(vf), "vt": vt.map(ts), "rf": ts(rf), "rt": rt.map(ts) })
    }

    #[tokio::test]
    async fn ended_claims_cap_at_100_newest_first() {
        let mut rows: Vec<Value> = (0..100u32)
            .map(|i| {
                ended(
                    &format!("r{i:03}"),
                    vec![row(0, None, 0, Some(i + 1))],
                    &[i + 1],
                    &[],
                )
            })
            .collect();
        rows.push(ended("x1", vec![row(0, Some(5), 0, None)], &[], &[]));
        rows.push(ended("x2", vec![row(0, Some(6), 0, None)], &[], &[]));
        let graph = ScriptedReader::new(vec![vec![], rows, probe(), vec![], vec![]]);
        let d = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        assert_eq!(d.ended_claims.len(), 100);
        assert_eq!(d.ended_claims_total, 102);
        assert!(d.ended_claims_truncated);
        assert_eq!(d.ended_claims[0].belief_id, "r099");
        assert!(
            d.ended_claims
                .iter()
                .all(|c| c.reason == EndReason::Retracted)
        );

        let few = vec![
            ended("x1", vec![row(0, Some(5), 0, None)], &[], &[]),
            ended("r1", vec![row(0, None, 0, Some(3))], &[3], &[]),
        ];
        let graph = ScriptedReader::new(vec![vec![], few, probe(), vec![], vec![]]);
        let d = detection(
            &graph,
            &alice(),
            &present(),
            PrecisionWindow::DEFAULT,
            "detections/a",
        )
        .await
        .expect("detection");
        let ids: Vec<&str> = d
            .ended_claims
            .iter()
            .map(|c| c.belief_id.as_str())
            .collect();
        assert_eq!(ids, ["r1", "x1"]);
        assert_eq!(d.ended_claims[1].reason, EndReason::Expired);
        assert_eq!(d.ended_claims[1].ended_recorded_at, None);
    }

    #[test]
    fn end_reason_is_the_earliest_edge_and_supersession_wins_a_tie() {
        let t = |m| dt(&ts(m));
        assert_eq!(
            end_reason(&[t(600)], &[t(660)]),
            (EndReason::Retracted, Some(t(600)))
        );
        assert_eq!(
            end_reason(&[t(600)], &[t(600)]),
            (EndReason::Superseded, Some(t(600)))
        );
        assert_eq!(end_reason(&[], &[]), (EndReason::Expired, None));
    }

    #[test]
    fn a_technique_retired_at_must_be_a_datetime() {
        let mut row = claim("detections/a", "b1", "techniques/t", Value::Null);
        assert!(technique(&row).expect("a technique").live);
        row["retired_at"] = json!(ts(5));
        assert!(!technique(&row).expect("a technique").live);
        row["retired_at"] = json!(true);
        assert!(matches!(technique(&row), Err(DetectError::Malformed(_))));
    }

    fn dt(s: &str) -> gecko_extension_api::DateTime {
        parse_dt(&json!({ "x": s }), "x").unwrap().unwrap()
    }

    fn iv(vf: u32, vt: Option<u32>, rf: u32, rt: Option<u32>) -> Interval {
        Interval {
            vf: dt(&ts(vf)),
            vt: vt.map(|m| dt(&ts(m))),
            rf: dt(&ts(rf)),
            rt: rt.map(|m| dt(&ts(m))),
        }
    }

    #[test]
    fn ended_claim_valid_to_comes_from_the_reference_row() {
        let point = BitemporalPoint::AsRecorded {
            valid_at: dt(&ts(100)),
            recorded_at: dt(&ts(50)),
        };
        // Closed at 60, after the recorded time: it reads as open at the point.
        let rows = [iv(0, Some(90), 0, Some(60)), iv(0, Some(40), 60, None)];
        let r = reference_row(&rows, &point).expect("a row");
        assert_eq!(r.vt, Some(dt(&ts(90))));
    }

    #[test]
    fn reference_row_prefers_the_open_row_holding_at_the_point() {
        let point = BitemporalPoint::Present { now: dt(&ts(100)) };
        let rows = [
            iv(200, None, 10, None),
            iv(20, Some(80), 10, None),
            iv(10, Some(90), 10, None),
            iv(0, None, 5, Some(5)),
        ];
        let r = reference_row(&rows, &point).expect("a row");
        assert_eq!((r.vf, r.vt), (dt(&ts(20)), Some(dt(&ts(80)))));
        let closed = [iv(0, None, 5, Some(7)), iv(0, None, 8, Some(9))];
        assert_eq!(reference_row(&closed, &point).unwrap().rf, dt(&ts(8)));
        assert!(reference_row(&[iv(0, None, 5, Some(5))], &point).is_none());
    }

    #[tokio::test]
    async fn a_window_past_the_earliest_time_is_invalid() {
        let graph = ScriptedReader::new(vec![]);
        let point = BitemporalPoint::AsOf {
            valid_at: chrono::DateTime::<Utc>::MIN_UTC,
        };
        let window = PrecisionWindow::new(1).unwrap();
        match detection(&graph, &alice(), &point, window, "detections/a").await {
            Err(DetectError::InvalidInput { field, .. }) => assert_eq!(field, "window"),
            other => panic!("expected an invalid window, got {other:?}"),
        }
        match detections(&graph, &alice(), &point, window).await {
            Err(DetectError::InvalidInput { field, .. }) => assert_eq!(field, "window"),
            other => panic!("expected an invalid window, got {other:?}"),
        }
    }
}
