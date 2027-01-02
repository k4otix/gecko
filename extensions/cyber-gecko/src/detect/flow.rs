//! An Attack Flow of a source: what its steps are, in which order, and where they could first
//! be seen here.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Datelike;
use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use super::catalog::cut_chars;
use super::held::{Held, NOT_THE_ONE_IN_THE_ROW};
use super::hops::references;
use super::links::{ATTACK, MAX_QUOTE_CHARS, attack_source, reply_sources, scope_of};
use super::paths::{order, unseen};
use super::related::Family;
use super::request::MAX_NAME_CHARS;
use super::source_report::{check_readable, reference, replaced_ids};
use super::source_reports::{Part, parts};
use super::threat::by_id;
use super::{
    DetectError, FlowHead, FlowNext, FlowOtherTechnique, FlowReport, FlowStep, FlowTechnique,
    HeldTechnique, PlatformCheckStatus, ReferenceBasis, ReportRequest, StepKind, StepRelated,
    ThreatBasis,
};
use crate::intel::When;
use crate::intel::read::{Access, Intel, RecordRow, StepDetails, ThingKind};

/// The most other things that a step shows.
const MAX_RELATED: usize = 10;

/// The scopes of a flow that says what someone could do, and not what anyone did.
const PLANS: [&str; 2] = ["emulation-plan", "attack-tree"];

/// The note on a flow with `scope`, when it tells of nothing that happened.
pub(super) fn plan_note(scope: Option<&str>) -> Option<&'static str> {
    scope.filter(|scope| PLANS.contains(scope)).map(
        |_| "the flow is a plan or a tree of possible attacks, not an account of what happened",
    )
}

/// What the notes on a flow depend on.
#[derive(Debug, Clone, Copy, Default)]
struct Facts<'a> {
    /// Whether a step is visible.
    sees_a_step: bool,
    has_and: bool,
    has_unseen_end: bool,
    loops: bool,
    /// How many actions name no technique.
    without_technique: usize,
    /// How many steps no start leads to.
    unreached: usize,
    has_start: bool,
    /// Whether a step has a time in 1970.
    counts_from_1970: bool,
    scope: Option<&'a str>,
}

fn flow_notes(facts: &Facts) -> Vec<String> {
    let mut notes = Vec::new();
    let mut note = |is_so: bool, text: &str| {
        if is_so {
            notes.push(text.to_string());
        }
    };
    note(
        facts.sees_a_step,
        "the flow does not say on which platform a step was done: `visible_on` is where its \
         technique could be seen here, and a rule for a technique may not see this way of doing it",
    );
    note(
        facts.has_and && facts.has_unseen_end,
        "an AND needs every branch that leads to it, so an end in `unseen_ends` may follow a \
         step that is visible in another branch",
    );
    note(
        facts.loops,
        "a way that stays in a loop has no end, and is not in `unseen_ends`",
    );
    let (name, are) = match facts.without_technique {
        1 => ("1 action names".to_string(), "it is"),
        n => (format!("{n} actions name"), "they are"),
    };
    note(
        facts.without_technique > 0,
        &format!("{name} no technique, so nothing can say whether {are} visible"),
    );
    note(
        facts.has_start && facts.unreached > 0,
        &format!(
            "no start of the flow leads to {} of its steps, which are in neither \
             `first_visible` nor `unseen_ends`",
            facts.unreached
        ),
    );
    note(
        !facts.has_start,
        "the flow names no step that it starts with, so `first_visible` and `unseen_ends` are null",
    );
    note(
        facts.counts_from_1970,
        "a time in 1970 most likely tells only how long after the start a step was",
    );
    notes.extend(plan_note(facts.scope).map(String::from));
    notes
}

/// The Attack Flow of the source that `req` names, when `access` allows it, with the claims and
/// findings holding at `point` that `actor` may see.
pub async fn flow(
    graph: &dyn GraphReader,
    access: Access,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ReportRequest,
) -> Result<FlowReport, DetectError> {
    let intel = Intel::read(graph, access).await?;
    flow_with(graph, actor, point, req, &intel).await
}

/// [`flow`] over an already-loaded [`Intel`] snapshot.
pub async fn flow_with(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ReportRequest,
    intel: &Intel,
) -> Result<FlowReport, DetectError> {
    let source = req.source.as_str();
    check_readable(intel, source)?;
    let whole = intel.flow_of(source).ok_or_else(|| DetectError::NotFound {
        resource: "attack flow".into(),
        id: source.into(),
        message: format!(
            "the source '{source}' holds no Attack Flow; if its file has one, load the file \
                 again"
        ),
    })?;
    let (techniques, other_techniques) = done(intel, source);
    let retired: Vec<String> = other_techniques
        .keys()
        .filter(|id| {
            let thing = intel.things.get(**id);
            thing.is_some_and(|t| t.concept_id.is_some())
        })
        .map(ToString::to_string)
        .collect();
    let whole_keys = BTreeSet::from([whole.key.as_str()]);
    let empty_known = BTreeMap::new();
    let (graphed, mut described, references, family, attack) = tokio::try_join!(
        Graphed::read(graph, intel, source, whole),
        intel.described(graph, &whole_keys),
        references(graph, intel, &empty_known, retired.iter()),
        Family::read(graph),
        attack_source(graph),
    )?;
    let described = described.remove(&whole.key).unwrap_or_default();

    let ids = techniques.keys().map(ToString::to_string).collect();
    let held = Held::read(graph, actor, point, &family, &ids).await?;
    let mut listed = Vec::new();
    for (id, records) in &techniques {
        let technique = family.get(id).ok_or_else(|| {
            DetectError::Malformed(format!("the technique '{id}' has no live row"))
        })?;
        let mut related = held.related(id)?;
        related.retain(|r| r.is_held());
        listed.push(FlowTechnique {
            held: held.technique(technique),
            replaced_ids: replaced_ids(records),
            related_techniques: related,
        });
    }
    listed.sort_by(|a, b| {
        (
            a.held.attack_id.is_none(),
            a.held.attack_id.as_deref(),
            a.held.concept_id.as_str(),
        )
            .cmp(&(
                b.held.attack_id.is_none(),
                b.held.attack_id.as_deref(),
                b.held.concept_id.as_str(),
            ))
    });
    let mut others = other_techniques
        .iter()
        .map(|(id, records)| reference(intel, &references, (id, records)))
        .collect::<Result<Vec<_>, _>>()?;
    others.sort_by(by_id);

    let steps = graphed.steps(intel, &visible_on(&listed));
    let visible: Vec<bool> = graphed
        .numbers
        .iter()
        .map(|n| !steps[n - 1].visible_on.is_empty())
        .collect();
    let met = unseen(&graphed.starts, &graphed.next(), &visible);
    let has_start = !graphed.starts.is_empty();
    let numbered = |of: &mut dyn Iterator<Item = usize>| -> Vec<usize> {
        let mut numbers: Vec<usize> = of.map(|step| graphed.numbers[step]).collect();
        numbers.sort_unstable();
        numbers
    };
    let times = steps.iter().flat_map(|s| [s.from, s.until]).flatten();
    let action = |s: &&FlowStep| s.kind == StepKind::Action && s.technique.is_none();
    let is_and = |s: &FlowStep| s.kind == StepKind::Operator && s.name.as_deref() == Some("AND");
    let mut notes = flow_notes(&Facts {
        sees_a_step: visible.contains(&true),
        has_and: steps.iter().any(is_and),
        has_unseen_end: !met.ends.is_empty(),
        loops: met.loops,
        without_technique: steps.iter().filter(action).count(),
        unreached: steps.len() - graphed.reached,
        has_start,
        counts_from_1970: times.into_iter().any(|time| time.year() == 1970),
        scope: whole.scope.as_deref(),
    });
    if !listed.is_empty() {
        notes.extend(held.notes());
    }
    if listed.iter().any(|t| !t.related_techniques.is_empty()) {
        notes.push(NOT_THE_ONE_IN_THE_ROW.into());
    }

    let shown: Vec<&HeldTechnique> = listed.iter().map(|t| &t.held).collect();
    let mut sources = BTreeSet::from([source.to_string()]);
    if !listed.is_empty() || !retired.is_empty() {
        sources.insert(ATTACK.into());
    }
    Ok(FlowReport {
        basis: ThreatBasis {
            claims: point.basis(),
            findings: point.basis(),
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
            sensors: ReferenceBasis::Current,
            sources: ReferenceBasis::Current,
        },
        withheld_sources: intel.withheld,
        source: source.into(),
        sources: reply_sources(&sources, intel, attack),
        flow: FlowHead {
            id: whole.id().into(),
            title: name(whole.title.as_deref()),
            scope: scope_of(whole),
            author: name(described.author.as_deref()),
            quote: quote(described.description.as_deref()),
            starts: numbered(&mut graphed.starts.iter().copied()),
            first_visible: has_start.then(|| numbered(&mut met.first_visible.into_iter())),
            unseen_ends: has_start.then(|| numbered(&mut met.ends.into_iter())),
        },
        rules: held.rules(&shown)?,
        procedures: held.procedures(&shown),
        steps,
        techniques: listed,
        other_techniques: others
            .into_iter()
            .map(|technique| FlowOtherTechnique {
                retired: technique.concept_id.is_some(),
                id: technique.id,
                attack_id: technique.attack_id,
                name: technique.title,
            })
            .collect(),
        notes,
    })
}

fn name(text: Option<&str>) -> Option<String> {
    text.map(|t| cut_chars(t, MAX_NAME_CHARS))
}

fn quote(text: Option<&str>) -> Option<String> {
    text.map(|t| cut_chars(t, MAX_QUOTE_CHARS))
}

/// The source's records of each technique, by the technique's id.
type Techniques<'a> = BTreeMap<&'a str, Vec<&'a RecordRow>>;

/// The techniques that the steps of `source`'s flow do: the live ones, and those that ATT&CK
/// does not have or has retired and not replaced.
fn done<'a>(intel: &'a Intel, source: &str) -> (Techniques<'a>, Techniques<'a>) {
    let done = intel.done_in(source);
    let mut parts = parts(intel, source);
    let mut part = |part: Part| {
        let mut techniques = parts.remove(&part).unwrap_or_default();
        techniques.retain(|id, _| done.contains(id));
        techniques
    };
    (part(Part::Technique), part(Part::OtherTechnique))
}

/// The platforms on which each of the `listed` techniques could be seen, by its concept id: it
/// has a claim, and the sensors cover it there.
fn visible_on(listed: &[FlowTechnique]) -> BTreeMap<&str, Vec<String>> {
    let claimed = listed.iter().filter(|t| !t.held.claims.is_empty());
    claimed
        .map(|t| {
            let on = t.held.telemetry.iter();
            let covered = on.filter(|p| p.status == PlatformCheckStatus::Covered);
            let platforms = covered.map(|p| p.platform.clone()).collect();
            (t.held.concept_id.as_str(), platforms)
        })
        .collect()
}

/// The steps of a flow and its arrows. A step is an index in `records` but in a reply, where it
/// has a number.
struct Graphed<'a> {
    source: &'a str,
    /// By id.
    records: Vec<&'a RecordRow>,
    /// By record key.
    details: BTreeMap<String, StepDetails>,
    starts: Vec<usize>,
    /// The steps that each step leads to, with when.
    arrows: Vec<BTreeSet<(usize, When)>>,
    /// The steps in the order of their numbers.
    order: Vec<usize>,
    /// The number of each step.
    numbers: Vec<usize>,
    /// How many steps a start leads to.
    reached: usize,
}

impl<'a> Graphed<'a> {
    async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        source: &'a str,
        whole: &RecordRow,
    ) -> Result<Graphed<'a>, DetectError> {
        let mut records: Vec<&RecordRow> =
            intel.records_of(source).filter(|r| r.is_step()).collect();
        records.sort_by_key(|r| r.id());
        let places = records.iter().enumerate();
        let places: BTreeMap<&str, usize> = places.map(|(n, r)| (r.key.as_str(), n)).collect();
        let place = |key: &str| {
            let place = places.get(key).copied();
            place.ok_or_else(|| {
                DetectError::Malformed(format!("an arrow leads to or from '{key}', no step"))
            })
        };
        let mut starts = BTreeSet::new();
        let mut arrows = vec![BTreeSet::new(); records.len()];
        let (arrow_rows, details) =
            tokio::try_join!(intel.arrows(graph, source), intel.steps(graph, source))?;
        for arrow in arrow_rows {
            let after = place(&arrow.after)?;
            if arrow.before == whole.key {
                starts.insert(after);
            } else {
                arrows[place(&arrow.before)?].insert((after, arrow.when));
            }
        }
        let mut read = Graphed {
            source,
            details,
            records,
            starts: starts.into_iter().collect(),
            arrows,
            order: vec![],
            numbers: vec![],
            reached: 0,
        };
        (read.order, read.reached) = order(&read.starts, &read.next());
        read.numbers = vec![0; read.order.len()];
        for (n, step) in read.order.iter().enumerate() {
            read.numbers[*step] = n + 1;
        }
        Ok(read)
    }

    /// The steps that each step leads to.
    fn next(&self) -> Vec<Vec<usize>> {
        let after = |arrows: &BTreeSet<(usize, When)>| arrows.iter().map(|(n, _)| *n).collect();
        self.arrows.iter().map(after).collect()
    }

    /// The steps as a reply has them, where `visible_on` has the platforms of each technique
    /// that could be seen.
    fn steps(&self, intel: &Intel, visible_on: &BTreeMap<&str, Vec<String>>) -> Vec<FlowStep> {
        let mut related = self.related(intel);
        let numbered = self.order.iter().enumerate();
        numbered
            .map(|(n, &step)| {
                let record = self.records[step];
                let details = self.details.get(&record.key).cloned().unwrap_or_default();
                let things = intel.named_by(&record.key);
                let mut things = things.filter_map(|key| intel.thing_of(key));
                let technique = things.find(|t| t.kind() == ThingKind::Technique);
                let on = technique.and_then(|t| visible_on.get(t.id.as_str()));
                let related = std::mem::take(&mut related[step]);
                let arrows = self.arrows[step].iter();
                let mut next: Vec<FlowNext> = arrows
                    .map(|&(after, when)| FlowNext {
                        n: self.numbers[after],
                        when,
                    })
                    .collect();
                next.sort_unstable();
                FlowStep {
                    n: n + 1,
                    id: record.id().into(),
                    kind: match record.kind.as_str() {
                        "attack-condition" => StepKind::Condition,
                        "attack-operator" => StepKind::Operator,
                        _ => StepKind::Action,
                    },
                    name: name(record.title.as_deref()),
                    quote: quote(details.description.as_deref()),
                    confidence: details.confidence,
                    from: details.began,
                    until: details.ended,
                    tactic: name(details.tactic.as_deref()),
                    technique: technique.map(|t| t.id.clone()),
                    visible_on: on.cloned().unwrap_or_default(),
                    related_more: related.len().saturating_sub(MAX_RELATED),
                    related: related.into_iter().take(MAX_RELATED).collect(),
                    next,
                }
            })
            .collect()
    }

    /// What the source ties to each step but its technique, by how, kind and id.
    fn related(&self, intel: &Intel) -> Vec<Vec<StepRelated>> {
        let places = self.records.iter().enumerate();
        let places: BTreeMap<&str, usize> = places.map(|(n, r)| (r.key.as_str(), n)).collect();
        let mut related = vec![Vec::new(); self.records.len()];
        let mut tie = |step: usize, how: &str, key: &str| {
            let (Some(record), Some(id)) = (intel.record(key), intel.id_of(key)) else {
                return;
            };
            related[step].push(StepRelated {
                id: id.to_string(),
                kind: record.kind.clone(),
                title: name(record.title.as_deref()),
                how: cut_chars(how, MAX_NAME_CHARS),
            });
        };
        for (step, record) in self.records.iter().enumerate() {
            for key in intel.named_by(&record.key) {
                match intel.record(key).map(|r| r.kind.as_str()) {
                    Some("attack-asset") => tie(step, "asset", key),
                    Some("process") => tie(step, "command", key),
                    _ => {}
                }
            }
        }
        for stated in intel.statements_of(self.source) {
            let ends = [
                (&stated.subject, &stated.object),
                (&stated.object, &stated.subject),
            ];
            for (step, other) in ends {
                if let Some(step) = places.get(step.as_str()) {
                    tie(*step, &stated.verb, other);
                }
            }
        }
        for related in &mut related {
            related.sort_by(|a, b| (&a.how, &a.kind, &a.id).cmp(&(&b.how, &b.kind, &b.id)));
            related.dedup();
        }
        related
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a limit of the answer not said, or said where it does not hold.
    #[test]
    fn notes() {
        let none = Facts {
            has_start: true,
            ..Facts::default()
        };
        let cases = [
            (none, None),
            (
                Facts {
                    sees_a_step: true,
                    ..none
                },
                Some("on which platform"),
            ),
            (
                Facts {
                    has_and: true,
                    has_unseen_end: true,
                    ..none
                },
                Some("an AND needs every branch"),
            ),
            (
                Facts {
                    has_and: true,
                    ..none
                },
                None,
            ),
            (
                Facts {
                    has_unseen_end: true,
                    ..none
                },
                None,
            ),
            (
                Facts {
                    loops: true,
                    ..none
                },
                Some("stays in a loop"),
            ),
            (
                Facts {
                    without_technique: 1,
                    ..none
                },
                Some("1 action names no technique, so nothing can say whether it is visible"),
            ),
            (
                Facts {
                    without_technique: 2,
                    ..none
                },
                Some("2 actions name no technique, so nothing can say whether they are visible"),
            ),
            (
                Facts {
                    unreached: 3,
                    ..none
                },
                Some("leads to 3 of its steps"),
            ),
            (
                Facts {
                    has_start: false,
                    unreached: 3,
                    ..none
                },
                Some("names no step that it starts with"),
            ),
            (
                Facts {
                    counts_from_1970: true,
                    ..none
                },
                Some("1970"),
            ),
            (
                Facts {
                    scope: Some("attack-tree"),
                    ..none
                },
                Some("not an account"),
            ),
        ];
        for (facts, want) in cases {
            let notes = flow_notes(&facts);
            assert_eq!(
                notes.len(),
                usize::from(want.is_some()),
                "{facts:?}: {notes:?}"
            );
            for (note, want) in notes.iter().zip(want) {
                assert!(note.contains(want), "{facts:?}: {note}");
            }
        }
    }
}
