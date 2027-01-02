//! One intelligence source whole: what it holds and states, who else has each thing, and what
//! is held here for each technique it names.
//!
//! Its words are ATT&CK's for what ATT&CK has, and else the source's own: what another source
//! calls the same thing, or says of it, is in that source's report. What is held here for a
//! technique is [`Held`], as in `threat`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use super::catalog::cut_chars;
use super::flow::plan_note;
use super::held::{Held, NOT_THE_ONE_IN_THE_ROW};
use super::hops::references;
use super::links::{ATTACK, Linked, MAX_QUOTE_CHARS, attack_source, reply_sources, said, scope_of};
use super::related::Family;
use super::request::MAX_NAME_CHARS;
use super::source_reports::{MAX_VALUE_CHARS, Part, counts, parts};
use super::threat::by_id;
use super::{
    DetectError, HeldReport, HeldTechnique, NamedBy, ReferenceBasis, ReportCounts, ReportIndicator,
    ReportOther, ReportOtherTechnique, ReportRelatedTechnique, ReportRequest, ReportStatement,
    ReportTechnique, ReportThreat, ReportVulnerability, SourceReport, StatusCounts, ThreatBasis,
    ThreatRef, Via,
};
use crate::intel::read::{Access, Intel, RecordDetails, RecordRow, StatementDetails, StatementRow};

/// The most indicators and observables that a report lists.
const MAX_INDICATORS: usize = 200;

/// The most records that a row shows of those that name its thing.
const MAX_NAMED_BY: usize = 10;

/// The most sources that a row shows of those that have its thing.
const MAX_ALSO_IN: usize = 10;

const ONLY_NAMED: &str = "a technique without `used_by` and `in_flow` is only named in this \
     source, which is not a use";
const READ_THE_FLOW: &str = "`flow` with this source has the steps of its Attack Flow in their \
     order, and what is held here for each";
const THE_TEAMS_PROCEDURES: &str = "a procedure is listed because it is tied to a technique \
     named here; it is the team's, and this source does not say that anyone used it";
const WHO_USES_A_RELATED_ONE: &str = "some techniques named here have a parent or \
     sub-techniques in ATT&CK, which others may use; `threats` with the technique shows who";
const WHO_ELSE_LINKS: &str = "`used_by` and `statements` are this source's word alone; the \
     `threat` of a user shows who else says so";

/// The source that `req` names, when `access` allows it, with the claims and findings holding
/// at `point` that `actor` may see.
pub async fn report(
    graph: &dyn GraphReader,
    access: Access,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ReportRequest,
) -> Result<SourceReport, DetectError> {
    let intel = Intel::read(graph, access).await?;
    report_with(graph, actor, point, req, &intel).await
}

/// [`report`] over an already-loaded [`Intel`] snapshot.
pub async fn report_with(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ReportRequest,
    intel: &Intel,
) -> Result<SourceReport, DetectError> {
    let source = req.source.as_str();
    check_readable(intel, source)?;
    let mut parts = parts(intel, source);
    let mut part = |part: Part| parts.remove(&part).unwrap_or_default();
    let (reports, threats, software) =
        (part(Part::Report), part(Part::Threat), part(Part::Software));
    let (techniques, other_techniques) = (part(Part::Technique), part(Part::OtherTechnique));
    let (vulnerabilities, others) = (part(Part::Vulnerability), part(Part::Other));
    let mut indicators: Vec<Entry> = part(Part::Indicator).into_iter().collect();
    // Chosen before their values are read.
    indicators.sort_by(|(a_id, a_records), (b_id, b_records)| {
        let ak = kind_of(a_records);
        let bk = kind_of(b_records);
        (ak != "indicator", ak, *a_id).cmp(&(bk != "indicator", bk, *b_id))
    });
    let held_indicators = indicators.len();
    indicators.truncate(MAX_INDICATORS);

    let in_attack: BTreeSet<String> = [&threats, &software, &other_techniques, &others]
        .into_iter()
        .flat_map(BTreeMap::keys)
        .filter(|id| {
            intel
                .things
                .get(**id)
                .is_some_and(|t| t.concept_id.is_some())
        })
        .map(ToString::to_string)
        .collect();
    let described: BTreeSet<&str> = reports
        .values()
        .chain(vulnerabilities.values())
        .chain(indicators.iter().map(|(_, records)| records))
        .flatten()
        .map(|r| r.key.as_str())
        .collect();
    let stated: BTreeSet<&str> = stated_in(intel, source).map(|s| s.key.as_str()).collect();
    let empty_known = BTreeMap::new();
    let (references, described, said, family, attack) = tokio::try_join!(
        references(graph, intel, &empty_known, in_attack.iter()),
        intel.described(graph, &described),
        intel.said(graph, &stated),
        Family::read(graph),
        attack_source(graph),
    )?;
    let rows = Rows {
        intel,
        source,
        named: intel.named_in(source),
        used: used(intel, source),
        done: intel.done_in(source),
        references,
        described,
        said,
    };

    let ids = techniques.keys().map(ToString::to_string).collect();
    let held = Held::read(graph, actor, point, &family, &ids).await?;
    let mut by_status = StatusCounts::default();
    let mut listed = Vec::new();
    for (id, records) in techniques {
        let technique = family.get(id).ok_or_else(|| {
            DetectError::Malformed(format!("the technique '{id}' has no live row"))
        })?;
        let technique = held.technique(technique);
        by_status.add(technique.status);
        let related = held.related(id)?.into_iter();
        let related = related
            .map(|related| {
                let also_in = rows.also_in_sources(&related.concept_id);
                ReportRelatedTechnique {
                    also_in: also_in.shown,
                    also_in_more: also_in.more,
                    related,
                }
            })
            .filter(|r| r.related.is_held() || !r.also_in.is_empty())
            .collect();
        let also_in = rows.also_in(id);
        listed.push(ReportTechnique {
            held: technique,
            replaced_ids: replaced_ids(&records),
            used_by: rows.used_by(id),
            in_flow: rows.done.contains(id),
            named: rows.named_by(id),
            also_in: also_in.shown,
            also_in_more: also_in.more,
            related_techniques: related,
        });
    }
    listed.sort_by(|a, b| {
        (
            a.used_by.is_empty() && !a.in_flow,
            a.held.attack_id.is_none(),
            a.held.attack_id.as_deref(),
            a.held.concept_id.as_str(),
        )
            .cmp(&(
                b.used_by.is_empty() && !b.in_flow,
                b.held.attack_id.is_none(),
                b.held.attack_id.as_deref(),
                b.held.concept_id.as_str(),
            ))
    });
    let shown: Vec<&HeldTechnique> = listed.iter().map(|t| &t.held).collect();
    let rules = held.rules(&shown)?;
    let procedures = held.procedures(&shown);

    let (indicators, cut): (Vec<_>, Vec<_>) =
        indicators.iter().map(|entry| rows.indicator(entry)).unzip();
    let cut = cut.into_iter().filter(|cut| *cut).count();
    let mut notes = Vec::new();
    if !listed.is_empty() {
        notes.extend(held.notes());
    }
    let other_techniques = rows.other_techniques(&other_techniques)?;
    let done = listed.iter().map(|t| (&t.used_by, t.in_flow));
    let mut done = done.chain(other_techniques.iter().map(|t| (&t.used_by, t.in_flow)));
    if done.any(|(used_by, in_flow)| used_by.is_empty() && !in_flow) {
        notes.push(ONLY_NAMED.into());
    }
    if listed.iter().any(|t| !t.related_techniques.is_empty()) {
        notes.push(NOT_THE_ONE_IN_THE_ROW.into());
    }
    let mut ids = listed.iter().map(|t| &t.held.concept_id);
    if ids.any(|id| !family.related(id).is_empty()) {
        notes.push(WHO_USES_A_RELATED_ONE.into());
    }
    if !procedures.is_empty() {
        notes.push(THE_TEAMS_PROCEDURES.into());
    }
    if !rows.said.is_empty() {
        notes.push(WHO_ELSE_LINKS.into());
    }
    if let Some(flow) = intel.flow_of(source) {
        notes.push(READ_THE_FLOW.into());
        notes.extend(plan_note(flow.scope.as_deref()).map(String::from));
    }
    let plural = |n: usize| if n == 1 { ("", "is") } else { ("s", "are") };
    match held_indicators - indicators.len() {
        0 => {}
        n => {
            let (s, are) = plural(n);
            notes.push(format!(
                "{n} indicator{s} {are} not listed: a report lists {MAX_INDICATORS}"
            ));
        }
    }
    if cut > 0 {
        let (s, are) = plural(cut);
        notes.push(format!(
            "{cut} listed indicator{s} {are} cut: a `value` or `pattern` has at most \
             {MAX_VALUE_CHARS} characters"
        ));
    }

    let mut report = SourceReport {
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
        sources: vec![],
        reports: reports.iter().map(|entry| rows.report(entry)).collect(),
        threats: rows.threats(&threats)?,
        software: rows.threats(&software)?,
        techniques: listed,
        other_techniques,
        vulnerabilities: rows.vulnerabilities(&vulnerabilities),
        indicators,
        others: rows.others(&others)?,
        statements: rows.statements()?,
        rules,
        procedures,
        counts: ReportCounts {
            techniques: by_status,
            held: counts(intel, source),
        },
        notes,
    };
    report.sources = reply_sources(&sources_in(&report), intel, attack);
    Ok(report)
}

/// Refuses a source that is not among those of `intel`. One that is withheld is not found, in
/// the same words as one that was never loaded.
pub(super) fn check_readable(intel: &Intel, source: &str) -> Result<(), DetectError> {
    if intel.sources.contains_key(source) {
        return Ok(());
    }
    Err(DetectError::NotFound {
        resource: "intel source".into(),
        message: format!(
            "no intelligence source that you may read has the id '{source}'; cyber_reports lists \
             those"
        ),
        id: source.into(),
    })
}

/// The id of a row, and the source's records of it: at least one.
type Entry<'a> = (&'a str, Vec<&'a RecordRow>);

/// What the rows of a report are made of.
struct Rows<'a> {
    intel: &'a Intel,
    source: &'a str,
    /// Which records of the source name each thing, by id.
    named: HashMap<&'a str, Vec<&'a str>>,
    /// Who uses each thing by the source's statements, both by id.
    used: HashMap<&'a str, BTreeMap<&'a str, Linked<'a>>>,
    /// The techniques that a step of the source's flow does, by id.
    done: BTreeSet<&'a str>,
    /// What ATT&CK has, by concept id.
    references: BTreeMap<String, ThreatRef>,
    /// By record key.
    described: BTreeMap<String, RecordDetails>,
    /// By statement key.
    said: BTreeMap<String, StatementDetails>,
}

/// The other sources that have a thing.
struct AlsoIn {
    /// The first [`MAX_ALSO_IN`].
    shown: Vec<String>,
    more: usize,
}

impl Rows<'_> {
    fn named_by(&self, id: &str) -> NamedBy {
        let by = self.named.get(id).map_or(&[][..], Vec::as_slice);
        let shown = &by[..by.len().min(MAX_NAMED_BY)];
        NamedBy {
            named_by: shown.iter().map(ToString::to_string).collect(),
            named_by_more: by.len() - shown.len(),
        }
    }

    /// The other sources that hold or name the thing `id`, `attack` first.
    fn also_in(&self, id: &str) -> AlsoIn {
        let thing = self.intel.things.get(id);
        let in_attack = thing.is_some_and(|thing| thing.concept_id.is_some());
        self.also_in_with(in_attack.then_some(ATTACK), id)
    }

    /// The other intelligence sources that hold or name the thing `id`.
    fn also_in_sources(&self, id: &str) -> AlsoIn {
        self.also_in_with(None, id)
    }

    /// `first`, then the other intelligence sources that hold or name the thing `id`.
    fn also_in_with(&self, first: Option<&str>, id: &str) -> AlsoIn {
        let sources = self.intel.things.get(id).map(|thing| thing.sources());
        let others = sources.into_iter().flatten().filter(|s| *s != self.source);
        let mut all = first.into_iter().chain(others);
        let shown = all.by_ref().take(MAX_ALSO_IN).map(String::from).collect();
        AlsoIn {
            shown,
            more: all.count(),
        }
    }

    fn used_by(&self, id: &str) -> Vec<Via> {
        let users = self.used.get(id).into_iter().flatten();
        users
            .map(|(user, linked)| Via {
                id: user.to_string(),
                link: linked.link(self.intel, &self.said),
            })
            .collect()
    }

    /// The first text that `of` finds in the details of `records`.
    fn text(
        &self,
        records: &[&RecordRow],
        of: fn(&RecordDetails) -> Option<&String>,
        max: usize,
    ) -> Option<String> {
        let details = records.iter().filter_map(|r| self.described.get(&r.key));
        details.filter_map(of).next().map(|t| cut_chars(t, max))
    }

    /// Each of `entries` with its reference, by ATT&CK id and then by id.
    fn referred<'e, 'r>(
        &self,
        entries: &'e BTreeMap<&str, Vec<&'r RecordRow>>,
    ) -> Result<Vec<(ThreatRef, &'e [&'r RecordRow])>, DetectError> {
        let mut all = entries
            .iter()
            .map(|(id, records)| {
                let reference = reference(self.intel, &self.references, (id, records))?;
                Ok((reference, records.as_slice()))
            })
            .collect::<Result<Vec<_>, DetectError>>()?;
        all.sort_by(|a, b| by_id(&a.0, &b.0));
        Ok(all)
    }

    fn report(&self, (id, records): (&&str, &Vec<&RecordRow>)) -> HeldReport {
        let details = records.iter().find_map(|r| self.described.get(&r.key));
        HeldReport {
            id: id.to_string(),
            kind: kind_of(records).into(),
            scope: records.iter().find_map(|r| scope_of(r)),
            title: title(records),
            author: self.text(records, |d| d.author.as_ref(), MAX_NAME_CHARS),
            published: details.and_then(|d| d.published),
            quote: self.text(records, |d| d.description.as_ref(), MAX_QUOTE_CHARS),
        }
    }

    fn threats(
        &self,
        entries: &BTreeMap<&str, Vec<&RecordRow>>,
    ) -> Result<Vec<ReportThreat>, DetectError> {
        let all = self.referred(entries)?.into_iter();
        Ok(all
            .map(|(threat, records)| {
                let also_in = self.also_in(&threat.id);
                ReportThreat {
                    kind: kind_of(records).into(),
                    live: self
                        .intel
                        .things
                        .get(&threat.id)
                        .is_none_or(|t| t.is_live()),
                    replaced_ids: replaced_ids(records),
                    named: self.named_by(&threat.id),
                    also_in: also_in.shown,
                    also_in_more: also_in.more,
                    threat,
                }
            })
            .collect())
    }

    fn other_techniques(
        &self,
        entries: &BTreeMap<&str, Vec<&RecordRow>>,
    ) -> Result<Vec<ReportOtherTechnique>, DetectError> {
        let all = self.referred(entries)?.into_iter();
        Ok(all
            .map(|(technique, _)| {
                let also_in = self.also_in(&technique.id);
                ReportOtherTechnique {
                    retired: technique.concept_id.is_some(),
                    used_by: self.used_by(&technique.id),
                    in_flow: self.done.contains(technique.id.as_str()),
                    named: self.named_by(&technique.id),
                    also_in: also_in.shown,
                    also_in_more: also_in.more,
                    id: technique.id,
                    attack_id: technique.attack_id,
                    name: technique.title,
                }
            })
            .collect())
    }

    fn vulnerabilities(
        &self,
        entries: &BTreeMap<&str, Vec<&RecordRow>>,
    ) -> Vec<ReportVulnerability> {
        let mut all: Vec<ReportVulnerability> = entries
            .iter()
            .map(|(id, records)| {
                let also_in = self.also_in(id);
                ReportVulnerability {
                    id: id.to_string(),
                    cve_id: records.iter().find_map(|r| r.cve_id.clone()),
                    title: title(records),
                    quote: self.text(records, |d| d.description.as_ref(), MAX_QUOTE_CHARS),
                    named: self.named_by(id),
                    also_in: also_in.shown,
                    also_in_more: also_in.more,
                }
            })
            .collect();
        all.sort_by(|a, b| {
            (a.cve_id.is_none(), a.cve_id.as_deref(), a.id.as_str()).cmp(&(
                b.cve_id.is_none(),
                b.cve_id.as_deref(),
                b.id.as_str(),
            ))
        });
        all
    }

    /// The row of an indicator, and whether its value or its pattern is cut.
    fn indicator(&self, (id, records): &Entry) -> (ReportIndicator, bool) {
        let details = records.iter().find_map(|r| self.described.get(&r.key));
        let details = details.cloned().unwrap_or_default();
        let is_long = |text: &Option<String>| {
            let text = text.as_deref().unwrap_or_default();
            text.chars().nth(MAX_VALUE_CHARS).is_some()
        };
        let cut = |text: &Option<String>| text.as_deref().map(|t| cut_chars(t, MAX_VALUE_CHARS));
        let row = ReportIndicator {
            id: id.to_string(),
            kind: kind_of(records).into(),
            value: cut(&details.value.value),
            pattern: cut(&details.value.pattern),
            valid_until: details.valid_until,
            title: title(records),
            named: self.named_by(id),
        };
        let is_cut = is_long(&details.value.value) || is_long(&details.value.pattern);
        (row, is_cut)
    }

    fn others(
        &self,
        entries: &BTreeMap<&str, Vec<&RecordRow>>,
    ) -> Result<Vec<ReportOther>, DetectError> {
        let all = self.referred(entries)?.into_iter();
        Ok(all
            .map(|(other, records)| ReportOther {
                kind: kind_of(records).into(),
                named: self.named_by(&other.id),
                id: other.id,
                title: other.title,
            })
            .collect())
    }

    fn statements(&self) -> Result<Vec<ReportStatement>, DetectError> {
        let id = |key: &str| {
            let id = self.intel.id_of(key).map(String::from);
            id.ok_or_else(|| DetectError::Malformed(format!("the record '{key}' has no row")))
        };
        let stated = stated_in(self.intel, self.source);
        stated
            .map(|statement| {
                Ok(ReportStatement {
                    subject: id(&statement.subject)?,
                    verb: cut_chars(&statement.verb, MAX_NAME_CHARS),
                    object: id(&statement.object)?,
                    said: said(self.intel, statement, &self.said),
                })
            })
            .collect()
    }
}

/// What `source` states, but for what it says of the steps of its flow.
fn stated_in<'a>(intel: &'a Intel, source: &str) -> impl Iterator<Item = &'a StatementRow> {
    let stated = intel.statements_of(source);
    stated.filter(|s| !intel.is_of_a_step(s))
}

/// Who uses each thing by the statements of `source`, both by id.
fn used<'a>(intel: &'a Intel, source: &str) -> HashMap<&'a str, BTreeMap<&'a str, Linked<'a>>> {
    let mut used: HashMap<&str, BTreeMap<&str, Linked>> = HashMap::new();
    for statement in stated_in(intel, source).filter(|s| s.verb == "uses") {
        let ends = (
            intel.id_of(&statement.subject),
            intel.id_of(&statement.object),
        );
        if let (Some(user), Some(thing)) = ends {
            let linked = used.entry(thing).or_default().entry(user).or_default();
            linked.stated.push(statement);
        }
    }
    used
}

/// The STIX type that the source gives the thing of `records`: that of the first.
fn kind_of<'a>(records: &[&'a RecordRow]) -> &'a str {
    records.first().map_or("", |r| &r.kind)
}

/// The first title that the source gives the thing of `records`.
fn title(records: &[&RecordRow]) -> Option<String> {
    let title = records.iter().find_map(|r| r.title.as_deref());
    title.map(|t| cut_chars(t, MAX_NAME_CHARS))
}

/// The thing of `records` in ATT&CK's words, which `references` has, or else in those of the
/// source of `records`.
pub(super) fn reference(
    intel: &Intel,
    references: &BTreeMap<String, ThreatRef>,
    (id, records): (&str, &[&RecordRow]),
) -> Result<ThreatRef, DetectError> {
    let thing = intel.things.get(id);
    if thing.is_some_and(|t| t.concept_id.is_some()) {
        let ours = references.get(id).cloned();
        return ours.ok_or_else(|| DetectError::Malformed(format!("the object '{id}' has no row")));
    }
    Ok(ThreatRef {
        id: id.into(),
        concept_id: None,
        attack_id: records.iter().find_map(|r| r.attack_id.clone()),
        title: title(records),
    })
}

/// The ATT&CK ids of `records` that ATT&CK has replaced, sorted.
pub(super) fn replaced_ids(records: &[&RecordRow]) -> Vec<String> {
    let ids: BTreeSet<&str> = records.iter().filter_map(|r| r.replaced_id()).collect();
    ids.into_iter().map(String::from).collect()
}

/// The source of `report`, and every other that has something of it.
fn sources_in(report: &SourceReport) -> BTreeSet<String> {
    let threats = report.threats.iter().chain(&report.software);
    let threats = threats.map(|t| &t.also_in);
    let techniques = report.techniques.iter();
    let related = techniques.clone().flat_map(|t| &t.related_techniques);
    let techniques = techniques.map(|t| &t.also_in);
    let techniques = techniques.chain(related.map(|r| &r.also_in));
    let others = report.other_techniques.iter().map(|t| &t.also_in);
    let vulnerabilities = report.vulnerabilities.iter().map(|v| &v.also_in);
    let all = threats.chain(techniques).chain(others);
    let mut ids: BTreeSet<String> = all.chain(vulnerabilities).flatten().cloned().collect();
    ids.insert(report.source.clone());
    ids
}
