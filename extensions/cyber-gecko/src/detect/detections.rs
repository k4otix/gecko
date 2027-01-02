//! The Detection Rules workbench: every detection rule with its status, claims and
//! precision at a bitemporal point, and one rule in full, composed host-side from
//! batched reads.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDateTime;
use gecko_extension_api::ledger::{Audience, Tier};
use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BitemporalPoint, DateTime, GraphReader, GraphValue};
use serde_json::Value;

use super::claim_procedure::{PROCEDURE_FETCH, claim_procedure};
use super::matrix::{NO_SENSOR_FILE, roll_up, strongest_first};
use super::point::{exists, holds, in_force};
use super::telemetry::{self, AnalyticCheck, PairTelemetry, PlatformStatus, RequirementStatus};
use super::{
    ActiveClaim, AnalyticReport, CellStatus, DetectError, DetectionBasis, DetectionDetail,
    DetectionVerdict, Detections, Disposition, EndReason, EndedClaim, Pair, PlatformCheckStatus,
    PlatformTelemetry, PrecisionWindow, ReferenceBasis, RequirementMet, RequirementReport,
    RuleClaimCell, RuleStatus, RuleSummary, ScheduledEnding, SensorRef, TechniqueBrief,
    TechniqueRef, TechniqueTelemetry, field, is_human_verified, live, live_replacements, method,
    opt_str, parse_verdict, rule_precision,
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

/// The fetch entries of belief `$b`'s method, owners, visibility and runs.
pub(super) const BELIEF_FETCH: &str = "\"method\": $b.method, \
     \"owners\": [ match $ow isa ownership, links (owned: $b, owner: $owa); \
                   $owa has agent-id $owid; fetch { \"a\": $owid }; ], \
     \"vis\": [ match $ov isa ownership, links (owned: $b), has visibility $ovv; \
                fetch { \"v\": $ovv }; ], \
     \"runs\": [ match source-link (memory: $b, origin: $sr); $sr isa doc-run, \
                 has run-id $srid; fetch { \"r\": $srid }; ]";

/// The fetch entry of belief `$b`'s endings in force at `point`.
pub(super) fn endings_fetch(point: &BitemporalPoint) -> String {
    format!(
        "\"endings\": [ match $e isa ending, links (ended: $b); {} \
                       fetch {{ \"edge_id\": $e.edge-id, \"at\": $e.created-at, \
                               \"effective_at\": $e.effective-at, \
                               \"successors\": [ match $e links (successor: $s); \
                                                 fetch {{ \"id\": $s.concept-id }}; ] }}; ]",
        in_force(point, "$e", "e")
    )
}

/// A read's `given` declarations and values: the point's, the actor's, then extras.
pub(super) struct Params {
    decls: String,
    names: Vec<String>,
    values: Vec<GraphValue>,
}

impl Params {
    pub(super) fn new(point: &BitemporalPoint, actor: &ActorId) -> Params {
        let (names, values) = point.params();
        let mut p = Params {
            decls: point.given_decls().to_string(),
            names,
            values,
        };
        p.push("actor", "string", GraphValue::from(actor.0.as_str()));
        p
    }

    pub(super) fn push(&mut self, name: &str, ty: &str, value: GraphValue) {
        self.decls.push_str(&format!(", ${name}: {ty}"));
        self.names.push(name.to_string());
        self.values.push(value);
    }

    pub(super) async fn read(
        &self,
        graph: &dyn GraphReader,
        body: &str,
    ) -> Result<Vec<Value>, DetectError> {
        Ok(graph
            .read(
                &format!("given {}; {body}", self.decls),
                &self.names,
                &self.values,
            )
            .await?)
    }

    /// Reads `body` once for each of `ids`, each as the string parameter `name`.
    pub(super) async fn read_each(
        &self,
        graph: &dyn GraphReader,
        name: &str,
        ids: &[&str],
        body: &str,
    ) -> Result<Vec<Value>, DetectError> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let names = [&self.names[..], &[name.to_string()]].concat();
        let row = |id: &&str| [&self.values[..], &[GraphValue::from(*id)]].concat();
        let rows: Vec<Vec<GraphValue>> = ids.iter().map(row).collect();
        let query = format!("given {}, ${name}: string; {body}", self.decls);
        Ok(graph.read_rows(&query, &names, &rows).await?)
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
    let existing_claims_query = format!(
        "match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                    detection-claim: $b); {} {} \
               $d has concept-id $lid; \
         select $lid; distinct; \
         fetch {{ \"logic_id\": $lid }};",
        exists(point, "$b", "e"),
        visible_to_actor("$b", "c", "actor")
    );
    let holding_query = format!(
        "match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                    detection-claim: $b); {} {} \
         fetch {{ \"logic_id\": $d.concept-id, \"belief_id\": $b.concept-id, {}, \
                 \"method\": $b.method, \"confidence\": $b.confidence }};",
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor"),
        TECHNIQUE_FETCH
    );
    let existing_verdicts_query = format!(
        "match alert-disposition (dispositioned-logic: $d, disposition-belief: $b); \
               {} {} \
               $d has concept-id $lid; \
         select $lid; distinct; \
         fetch {{ \"logic_id\": $lid }};",
        exists(point, "$b", "e"),
        visible_to_actor("$b", "c", "actor")
    );
    let attack_query = attack_probe();
    let (
        tagged_rows,
        existing_claims,
        holding,
        existing_verdicts,
        verdicts,
        attack_rows,
        platforms,
    ) = tokio::try_join!(
        async { Ok::<_, DetectError>(graph.read(TAGGED_RULES, &[], &[]).await?) },
        params.read(graph, &existing_claims_query),
        params.read(graph, &holding_query),
        params.read(graph, &existing_verdicts_query),
        window_verdicts(graph, actor, point, cut),
        async { Ok::<_, DetectError>(graph.read(&attack_query, &[], &[]).await?) },
        telemetry::declared_platforms(graph),
    )?;
    let mut members: BTreeSet<String> = tagged_rows
        .iter()
        .map(|row| field(row, "id"))
        .collect::<Result<_, _>>()?;
    for row in &existing_claims {
        members.insert(field(row, "logic_id")?);
    }
    let mut claims: BTreeMap<String, BTreeMap<String, HoldingClaim>> = BTreeMap::new();
    for row in &holding {
        let c = HoldingClaim::parse(row)?;
        claims
            .entry(field(row, "logic_id")?)
            .or_default()
            .insert(c.cell.belief_id.clone(), c);
    }
    for row in &existing_verdicts {
        members.insert(field(row, "logic_id")?);
    }
    let attack = !attack_rows.is_empty();
    let declared: Vec<String> = platforms.iter().cloned().collect();
    let pairs = live_pairs(claims.values().flat_map(|c| c.values()), &declared);
    let evaluated = telemetry::telemetry(graph, &pairs, &platforms).await?;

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

/// A rule's verdicts, each with its tier, by belief id.
pub(super) type RuleVerdicts = BTreeMap<String, (DetectionVerdict, Tier)>;

/// The verdicts holding at `point` that `actor` may see and that started at `cut` or
/// later, by the rule they are on.
pub(super) async fn window_verdicts(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    cut: DateTime,
) -> Result<BTreeMap<String, RuleVerdicts>, DetectError> {
    let mut windowed = Params::new(point, actor);
    windowed.push("cut", "datetime", GraphValue::Datetime(cut));
    let in_window = windowed
        .read(
            graph,
            &format!(
                "match $dl isa alert-disposition, \
                         links (dispositioned-logic: $d, disposition-belief: $b), \
                         has detection-verdict $v; \
                       $b has valid-from $since; $since >= $cut; {} {} \
                 fetch {{ \"logic_id\": $d.concept-id, \"belief_id\": $b.concept-id, \
                         \"verdict\": $v, \"method\": $b.method }};",
                holds(point, "$b", "h"),
                visible_to_actor("$b", "c", "actor")
            ),
        )
        .await?;
    let mut verdicts: BTreeMap<String, RuleVerdicts> = BTreeMap::new();
    for row in &in_window {
        verdicts.entry(field(row, "logic_id")?).or_default().insert(
            field(row, "belief_id")?,
            (parse_verdict(row)?, method(row)?.tier()),
        );
    }
    Ok(verdicts)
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
    let active_query = format!(
        "{on_logic} {} {} \
         fetch {{ \"belief_id\": $b.concept-id, \"valid_from\": $b.valid-from, {}, \
                 \"confidence\": $b.confidence, {}, {}, {} }};",
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor"),
        TECHNIQUE_FETCH,
        BELIEF_FETCH,
        endings_fetch(point),
        PROCEDURE_FETCH
    );
    let ended_query = format!(
        "{on_logic} {} not {{ {} }}; {} \
         fetch {{ \"belief_id\": $b.concept-id, {}, \
                 \"confidence\": $b.confidence, {}, \
                 \"valid_from\": $b.valid-from, \"valid_to\": $b.valid-to, {}, {} }};",
        exists(point, "$b", "e"),
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor"),
        TECHNIQUE_FETCH,
        BELIEF_FETCH,
        endings_fetch(point),
        PROCEDURE_FETCH
    );
    let (active_rows, ended_rows) = tokio::try_join!(
        params.read(graph, &active_query),
        params.read(graph, &ended_query),
    )?;

    let mut active: BTreeMap<String, ActiveClaim> = BTreeMap::new();
    for row in &active_rows {
        let claim = active_claim(row)?;
        active.insert(claim.belief_id.clone(), claim);
    }
    let mut ended: BTreeMap<String, EndedClaim> = BTreeMap::new();
    for row in &ended_rows {
        let claim = ended_claim(row)?;
        ended.insert(claim.belief_id.clone(), claim);
    }

    let dead: BTreeSet<String> = active
        .values()
        .map(|c| &c.technique)
        .chain(ended.values().map(|c| &c.technique))
        .filter(|t| !t.live)
        .map(|t| t.concept_id.clone())
        .collect();
    let attack_query = attack_probe();
    let (replacements, attack_rows, platforms) = tokio::try_join!(
        async {
            if dead.is_empty() {
                Ok(BTreeMap::new())
            } else {
                live_replacements(graph, &dead, "attack-pattern").await
            }
        },
        async { Ok::<_, DetectError>(graph.read(&attack_query, &[], &[]).await?) },
        telemetry::declared_platforms(graph),
    )?;
    for t in active
        .values_mut()
        .map(|c| &mut c.technique)
        .chain(ended.values_mut().map(|c| &mut c.technique))
    {
        t.replaced_by = replacements.get(&t.concept_id).cloned();
    }

    let attack = !attack_rows.is_empty();
    let declared: Vec<String> = platforms.iter().cloned().collect();
    let live_techniques: BTreeSet<String> = active
        .values()
        .filter(|c| c.technique.live)
        .map(|c| c.technique.concept_id.clone())
        .collect();
    let pairs: BTreeSet<Pair> = live_techniques
        .iter()
        .flat_map(|t| declared.iter().map(move |p| (t.clone(), p.clone())))
        .collect();
    let mut windowed = Params::new(point, actor);
    windowed.push("l", "string", GraphValue::from(logic_id));
    windowed.push("cut", "datetime", GraphValue::Datetime(cut));
    let step1_query = format!(
        "match $d isa concept, has concept-id $dcid; $dcid == $l; \
               $dl isa alert-disposition, \
                 links (dispositioned-logic: $d, disposition-belief: $b), \
                 has detection-verdict $v; \
               $b has valid-from $since; $since >= $cut; {} {} \
         fetch {{ \"belief_id\": $b.concept-id, \"verdict\": $v, \"at\": $since, \
                 \"method\": $b.method }};",
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor")
    );
    let ((evaluated, titles), step1) = tokio::try_join!(
        telemetry::telemetry_with_titles(graph, &pairs, &platforms),
        windowed.read(graph, &step1_query),
    )?;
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
        strongest_first(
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
    let mut held: BTreeMap<String, (DetectionVerdict, Tier, DateTime)> = BTreeMap::new();
    for row in &step1 {
        held.insert(
            field(row, "belief_id")?,
            (
                parse_verdict(row)?,
                method(row)?.tier(),
                required_dt(row, "at")?,
            ),
        );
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

/// The second step of the verdict read: each kept verdict's tier, owners,
/// visibility, run, visible assumptions and ending, read for the kept ids only.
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
    if let Some(tt) = point.recorded_at() {
        decls.push_str(", $pt_tt: datetime");
        names.push("pt_tt".into());
        fixed.push(GraphValue::Datetime(tt));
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
                                           links (resting: $b, assumption: $as); {} {} \
                                         $as has concept-id $asid; \
                                         fetch {{ \"id\": $asid }}; ], {} }};",
                in_force(point, "$ro", "r"),
                visible_to_actor("$as", "r", "actor"),
                endings_fetch(point)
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
                entrenchment: method(doc)?.tier(),
                visibility: visibility(doc)?,
                owners: owners(doc)?,
                run_id: run_id(doc)?,
                rests_on,
                ending: scheduled_ending(doc)?,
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
                entrenchment: method(row)?.tier(),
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
    verdicts: Option<impl Iterator<Item = (DetectionVerdict, Tier)>>,
) -> RuleSummary {
    let mut cells: Vec<&RuleClaimCell> = claims.iter().map(|c| &c.cell).collect();
    cells.sort_by(|a, b| {
        strongest_first(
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

/// Descending, with `None` after every value.
fn desc_none_last(a: Option<DateTime>, b: Option<DateTime>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

pub(super) fn basis(point: &BitemporalPoint) -> DetectionBasis {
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

pub(super) fn check_status(status: PlatformStatus) -> PlatformCheckStatus {
    match status {
        PlatformStatus::Covered => PlatformCheckStatus::Covered,
        PlatformStatus::Blind => PlatformCheckStatus::Blind,
        PlatformStatus::Unassessed => PlatformCheckStatus::Unassessed,
    }
}

/// One platform's checklist from its evaluation (none is unassessed).
pub(super) fn platform_telemetry(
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
    let status = check_status(evaluated.map_or(PlatformStatus::Unassessed, |e| e.status));
    let analytic = |a: &AnalyticCheck| AnalyticReport {
        analytic: a.analytic.clone(),
        concept_id: a.concept_id.clone(),
        status: if status == PlatformCheckStatus::Unassessed {
            PlatformCheckStatus::Unassessed
        } else if a.covered() {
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
                    RequirementStatus::Unassessed => RequirementMet::Unassessed,
                },
            })
            .collect(),
    };
    PlatformTelemetry {
        platform: platform.to_string(),
        status,
        analytics: evaluated
            .map(|e| e.analytics.iter().map(analytic).collect())
            .unwrap_or_default(),
    }
}

fn active_claim(row: &Value) -> Result<ActiveClaim, DetectError> {
    let method = method(row)?;
    Ok(ActiveClaim {
        belief_id: field(row, "belief_id")?,
        technique: technique(row)?,
        procedure: claim_procedure(row)?,
        entrenchment: method.tier(),
        confidence: opt_f64(row, "confidence")?,
        visibility: visibility(row)?,
        owners: owners(row)?,
        method,
        run_id: run_id(row)?,
        valid_from: required_dt(row, "valid_from")?,
        ending: scheduled_ending(row)?,
    })
}

/// The one ending in force of the belief in `row`, if it has any.
fn ending_in_force(row: &Value) -> Result<Option<&Value>, DetectError> {
    match list(row, "endings")? {
        [] => Ok(None),
        [ending] => Ok(Some(ending)),
        several => Err(DetectError::Malformed(format!(
            "a belief has {} endings in force, not one: {row}",
            several.len()
        ))),
    }
}

/// The ending of a belief that holds, which must have an effective time.
pub(super) fn scheduled_ending(row: &Value) -> Result<Option<ScheduledEnding>, DetectError> {
    ending_in_force(row)?
        .map(|ending| {
            Ok(ScheduledEnding {
                edge_id: field(ending, "edge_id")?,
                effective_at: required_dt(ending, "effective_at")?,
            })
        })
        .transpose()
}

fn ended_claim(row: &Value) -> Result<EndedClaim, DetectError> {
    let ending = ending_in_force(row)?;
    let (reason, effective_at) = match ending {
        None => (EndReason::Expired, None),
        Some(ending) => (
            if list(ending, "successors")?.is_empty() {
                EndReason::Retracted
            } else {
                EndReason::Superseded
            },
            parse_dt(ending, "effective_at")?,
        ),
    };
    Ok(EndedClaim {
        belief_id: field(row, "belief_id")?,
        technique: technique(row)?,
        procedure: claim_procedure(row)?,
        entrenchment: method(row)?.tier(),
        confidence: opt_f64(row, "confidence")?,
        visibility: visibility(row)?,
        owners: owners(row)?,
        run_id: run_id(row)?,
        valid_from: required_dt(row, "valid_from")?,
        valid_to: effective_at.map_or_else(|| parse_dt(row, "valid_to"), |at| Ok(Some(at)))?,
        reason,
        edge_id: ending.map(|e| field(e, "edge_id")).transpose()?,
        ended_recorded_at: ending.map(|e| required_dt(e, "at")).transpose()?,
    })
}

/// The technique in a row that names its columns `technique_concept_id`, `attack_id`, `name`,
/// `retired`, `revoked`, `deprecated` and `retired_at`; its replacement is left to fill in.
pub(super) fn technique(row: &Value) -> Result<TechniqueRef, DetectError> {
    let flag = |name: &str| -> Result<bool, DetectError> {
        match row.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(DetectError::Malformed(format!(
                "a technique row has a wrongly typed `{name}`: {row}"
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

pub(super) fn opt_f64(row: &Value, name: &str) -> Result<Option<f64>, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or_else(|| {
            DetectError::Malformed(format!("a row has a non-numeric `{name}`: {row}"))
        }),
    }
}

/// The documents in the list `key` of `row`; an absent list is malformed.
pub(super) fn list<'a>(row: &'a Value, key: &str) -> Result<&'a [Value], DetectError> {
    row.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| DetectError::Malformed(format!("a row's `{key}` is not a list: {row}")))
}

/// The strings `inner` of the documents in the list `key` of `row`.
fn sub_strings(row: &Value, key: &str, inner: &str) -> Result<Vec<String>, DetectError> {
    list(row, key)?.iter().map(|d| field(d, inner)).collect()
}

pub(super) fn owners(row: &Value) -> Result<Vec<String>, DetectError> {
    let mut owners = sub_strings(row, "owners", "a")?;
    owners.sort();
    owners.dedup();
    Ok(owners)
}

fn run_id(row: &Value) -> Result<Option<String>, DetectError> {
    Ok(sub_strings(row, "runs", "r")?.into_iter().min())
}

/// A belief's visibility, from its one ownership.
pub(super) fn visibility(row: &Value) -> Result<Audience, DetectError> {
    match sub_strings(row, "vis", "v")?.as_slice() {
        [v] => Audience::from_str(v)
            .ok_or_else(|| DetectError::Malformed(format!("an unknown visibility `{v}`: {row}"))),
        several => Err(DetectError::Malformed(format!(
            "a belief has {} visibilities, not one: {row}",
            several.len()
        ))),
    }
}

/// The datetime `name` of `row` in the driver's naive-UTC form; absent or null is
/// `None`.
pub(super) fn parse_dt(row: &Value, name: &str) -> Result<Option<DateTime>, DetectError> {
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

pub(super) fn required_dt(row: &Value, name: &str) -> Result<DateTime, DetectError> {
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

    fn claim(logic: &str, belief: &str, tech: &str, method: &str) -> Value {
        json!({
            "logic_id": logic, "belief_id": belief, "technique_concept_id": tech,
            "attack_id": "T1059.001", "name": "PowerShell", "retired": null,
            "revoked": false, "deprecated": false, "retired_at": null,
            "method": method, "confidence": 0.9,
            "valid_from": ts(0), "owners": [{ "a": "alice" }], "vis": [{ "v": "team" }],
            "runs": [], "valid_to": null, "endings": [], "procedures": []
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
            vec![claim("playbooks/p", "b1", "techniques/t", "llm-synthesis")],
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
        let mut dead = claim("detections/a", "b1", "techniques/old", "human-assertion");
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
                        "method": "human-assertion" }),
                json!({ "logic_id": "detections/a", "belief_id": "v1", "verdict": "true-positive",
                        "method": "human-assertion" }),
                json!({ "logic_id": "detections/a", "belief_id": "v2", "verdict": "false-positive",
                        "method": "llm-synthesis" }),
                json!({ "logic_id": "detections/a", "belief_id": "v3", "verdict": "benign-true",
                        "method": "llm-synthesis" }),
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
        assert_eq!(tiers, [Tier::UserStated, Tier::Llm]);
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
    async fn the_list_refuses_an_unknown_method() {
        let graph = list_script(json!({ "logic_id": "detections/a", "belief_id": "v1",
                                        "verdict": "true-positive", "method": "guru" }));
        let out = detections(&graph, &alice(), &present(), PrecisionWindow::DEFAULT).await;
        graph.discard_rest();
        assert!(matches!(out, Err(DetectError::Malformed(_))), "{out:?}");
    }

    #[tokio::test]
    async fn the_detail_refuses_an_unknown_method() {
        let graph = verdict_script(vec![stated("v1", "true-positive", 1, "guru")], vec![]);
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
    async fn the_reads_fetch_the_method_of_the_verdict() {
        let fetch = "\"method\": $b.method";
        let list = list_script(json!({ "logic_id": "detections/a", "belief_id": "v1",
                                       "verdict": "true-positive", "method": "llm-synthesis" }));
        detections(&list, &alice(), &present(), PrecisionWindow::DEFAULT)
            .await
            .expect("detections");
        let in_window = &list.calls()[4].0;
        assert!(in_window.contains(fetch), "{in_window}");

        let detail = verdict_script(
            vec![stated("v1", "true-positive", 1, "llm-synthesis")],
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
        json!({ "belief_id": id, "verdict": verdict, "at": ts(m), "method": "llm-synthesis" })
    }

    fn stated(id: &str, verdict: &str, m: u32, method: &str) -> Value {
        json!({ "belief_id": id, "verdict": verdict, "at": ts(m), "method": method })
    }

    fn enrichment(id: &str) -> Vec<Value> {
        vec![json!({
            "belief_id": id, "method": "llm-synthesis", "owners": [{ "a": "alice" }],
            "vis": [{ "v": "private" }], "runs": [{ "r": "run-1" }], "rests_on": [], "endings": []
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
                let method = if i < 10 {
                    "human-assertion"
                } else {
                    "llm-synthesis"
                };
                stated(&format!("v{i:03}"), v, i, method)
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
        assert_eq!(tiers, [Tier::UserStated, Tier::Llm]);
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
                claim("detections/a", "b1", "techniques/t", "llm-synthesis"),
                claim("detections/a", "b2", "techniques/t", "human-assertion"),
            ],
            vec![],
            probe(),
            vec![json!({ "platform": "windows" })],
            vec![json!({
                "technique": "techniques/t", "platforms": ["windows"],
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
        assert_eq!(d.claims[0].visibility, Audience::Team);
    }

    /// An ended claim with the window `[0, valid_to)` and its endings in force.
    fn ended(id: &str, valid_to: Option<u32>, endings: Vec<Value>) -> Value {
        let mut c = claim("detections/a", id, "techniques/t", "llm-synthesis");
        c["valid_to"] = json!(valid_to.map(ts));
        c["endings"] = Value::Array(endings);
        c
    }

    fn ending(at: u32, effective_at: Option<u32>, successors: &[&str]) -> Value {
        json!({ "edge_id": format!("mem/edge/{at}"), "at": ts(at),
                "effective_at": effective_at.map(ts),
                "successors": successors.iter().map(|s| json!({ "id": s })).collect::<Vec<_>>() })
    }

    #[tokio::test]
    async fn ended_claims_cap_at_100_newest_first() {
        let mut rows: Vec<Value> = (0..100u32)
            .map(|i| ended(&format!("r{i:03}"), None, vec![ending(i + 1, None, &[])]))
            .collect();
        rows.push(ended("x1", Some(5), vec![]));
        rows.push(ended("x2", Some(6), vec![]));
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
            ended("x1", Some(5), vec![]),
            ended("r1", None, vec![ending(3, None, &[])]),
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

    /// catches: a reason that ignores the successor, an edge id left out, and a `valid_to`
    /// that ignores the effective time or loses the end of the window.
    #[test]
    fn an_ended_claim_says_how_it_ended_and_until_when_it_held() {
        let cases = [
            (Some(90), vec![], EndReason::Expired, Some(90)),
            (
                Some(90),
                vec![ending(50, None, &[])],
                EndReason::Retracted,
                Some(90),
            ),
            (
                None,
                vec![ending(50, None, &[])],
                EndReason::Retracted,
                None,
            ),
            (
                None,
                vec![ending(50, None, &["b2"])],
                EndReason::Superseded,
                None,
            ),
            (
                Some(90),
                vec![ending(50, Some(40), &["b2"])],
                EndReason::Superseded,
                Some(40),
            ),
            (
                Some(90),
                vec![ending(50, Some(40), &[])],
                EndReason::Retracted,
                Some(40),
            ),
        ];
        for (window_end, endings, reason, valid_to) in cases {
            let row = ended("b1", window_end, endings.clone());
            let claim = ended_claim(&row).expect("an ended claim");
            assert_eq!(claim.reason, reason, "{row}");
            assert_eq!(claim.valid_to, valid_to.map(|m| dt(&ts(m))), "{row}");
            let recorded = (!endings.is_empty()).then(|| dt(&ts(50)));
            assert_eq!(claim.ended_recorded_at, recorded, "{row}");
            let edge = (!endings.is_empty()).then_some("mem/edge/50");
            assert_eq!(claim.edge_id.as_deref(), edge, "{row}");
        }
        let two = ended("b1", None, vec![ending(3, None, &[]), ending(4, None, &[])]);
        assert!(matches!(ended_claim(&two), Err(DetectError::Malformed(_))));
    }

    /// catches: an ending hidden because its row is bad, and an ending with a successor taken
    /// for a bad one.
    #[test]
    fn a_holding_beliefs_ending_needs_an_effective_time() {
        let read = |endings| scheduled_ending(&ended("b1", None, endings));
        assert_eq!(read(vec![]).expect("no ending"), None);
        for successors in [&[][..], &["b2"]] {
            let found = read(vec![ending(50, Some(90), successors)]).expect("an ending");
            let to_come = ScheduledEnding {
                edge_id: "mem/edge/50".into(),
                effective_at: dt(&ts(90)),
            };
            assert_eq!(found, Some(to_come), "{successors:?}");
        }
        let never_held = vec![ending(50, None, &[])];
        let two = vec![ending(50, Some(90), &[]), ending(60, Some(90), &[])];
        for bad in [never_held, two] {
            let refused = read(bad.clone());
            assert!(
                matches!(refused, Err(DetectError::Malformed(_))),
                "{bad:?}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_technique_retired_at_must_be_a_datetime() {
        let mut row = claim("detections/a", "b1", "techniques/t", "llm-synthesis");
        assert!(technique(&row).expect("a technique").live);
        row["retired_at"] = json!(ts(5));
        assert!(!technique(&row).expect("a technique").live);
        row["retired_at"] = json!(true);
        assert!(matches!(technique(&row), Err(DetectError::Malformed(_))));
    }

    fn dt(s: &str) -> gecko_extension_api::DateTime {
        parse_dt(&json!({ "x": s }), "x").unwrap().unwrap()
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

    /// catches: a checklist that calls an analytic blind where its platform is
    /// unassessed.
    #[test]
    fn the_checklist_of_an_unassessed_pair_is_unassessed_throughout() {
        let requirement = crate::detect::telemetry::RequirementCheck {
            name: "auditd:SYSCALL".into(),
            key: "auditd:syscall".into(),
            channels: vec![],
            component_concept_id: "data-component/c".into(),
            component: None,
            component_key: None,
            status: RequirementStatus::Unassessed,
        };
        let analytic = |id: &str, requirements| AnalyticCheck {
            analytic: None,
            concept_id: id.into(),
            requirements,
        };
        let pair = PairTelemetry {
            status: PlatformStatus::Unassessed,
            analytics: vec![
                analytic("analytic/none", vec![]),
                analytic("analytic/one", vec![requirement]),
            ],
        };
        let checklist = platform_telemetry("Linux", Some(&pair), &BTreeMap::new());
        assert_eq!(checklist.status, PlatformCheckStatus::Unassessed);
        let statuses: Vec<_> = checklist.analytics.iter().map(|a| a.status).collect();
        assert_eq!(statuses, [PlatformCheckStatus::Unassessed; 2]);
        assert_eq!(
            serde_json::to_value(&checklist.analytics[1].requirements[0].met_by).unwrap(),
            json!({ "how": "unassessed" })
        );
    }
}
