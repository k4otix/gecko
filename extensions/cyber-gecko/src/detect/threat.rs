//! One adversary or piece of software, with what is held here for each of its techniques.
//!
//! The links come from ATT&CK or another source, and every link keeps how it was made: what
//! the threat does itself, what a campaign attributed to it did, and what only its software
//! can do are never merged. What is held here for a technique is [`Held`].

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use super::catalog::{cut_chars, object};
use super::held::{Held, NOT_THE_ONE_IN_THE_ROW};
use super::hops::{Closest, Hops, Uses, references};
use super::links::{
    ATTACK, Linked, MAX_QUOTE_CHARS, attack_source, only_named, reply_sources, scope_of, sources_of,
};
use super::matrix::LiveTechnique;
use super::overlay::{OverlayTarget, id_attribute, resolve_user};
use super::related::Family;
use super::request::MAX_NAME_CHARS;
use super::threats::row_of;
use super::{
    AllCounts, AttributedRef, CellStatus, DetectError, HeldTechnique, LinkCounts, Named,
    OtherCounts, OtherTechnique, ReferenceBasis, RelatedTechnique, Says, StixKind, Threat,
    ThreatBasis, ThreatCounts, ThreatObject, ThreatRef, ThreatReport, ThreatRequest,
    ThreatSoftware, ThreatSource, ThreatTechnique, ThreatUse, UsedBy, Via,
};
use crate::intel::read::{
    Access, Intel, RecordDetails, RecordRow, StatementDetails, Thing, ThingKind,
};

/// The most names that a reply shows of those a source gives a threat.
const MAX_SAID_NAMES: usize = 10;

/// The longest description a threat shows, in characters.
const MAX_DESCRIPTION_CHARS: usize = 2000;

const NOT_ITS_PROCEDURES: &str = "a procedure is listed because it is tied to a technique this \
     threat uses, not because the threat uses the procedure";
const NOT_IN_THE_OVERLAY: &str =
    "techniques of attributed campaigns are included here and not in the matrix overlay";
const NAMED_TOGETHER: &str = "a technique with `named_together` is named in the same report as \
     this threat, which does not say that the threat used it";
const NOT_HOW: &str = "this does not say how the threat performed a technique";

/// The threat that `req` names, as ATT&CK and the sources that `access` allows have it, with
/// the claims and findings holding at `point` that `actor` may see. Refuses an id of something
/// that uses no techniques or that ATT&CK has retired, whatever a source says of it.
pub async fn threat(
    graph: &dyn GraphReader,
    access: Access,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ThreatRequest,
) -> Result<Threat, DetectError> {
    let intel = Intel::read(graph, access).await?;
    threat_with(graph, actor, point, req, &intel).await
}

/// [`threat`] over an already-loaded [`Intel`] snapshot.
pub async fn threat_with(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ThreatRequest,
    intel: &Intel,
) -> Result<Threat, DetectError> {
    let in_attack = match target(graph, &req.id).await {
        Err(missing @ DetectError::NotFound { .. }) => Err(missing),
        other => Ok(other?),
    };
    let subject = match in_attack {
        Ok(target) => Subject::in_attack(graph, intel, &target).await?,
        Err(missing) => {
            let thing = in_a_source(intel, &req.id).ok_or(missing)?;
            Subject::in_sources(graph, intel, thing).await?
        }
    };
    let id = &subject.shown.id;
    let (mut hops, family) = tokio::try_join!(
        Hops::read(graph, intel, id, subject.kind),
        Family::read(graph),
    )?;

    let thing = subject.thing;
    let not_shown = thing.map_or((0, 0), |thing| not_shown(intel, &hops, thing));
    let mut found = found(intel, &mut hops, id);
    let mut techniques: Vec<(&LiveTechnique, Found)> = family
        .techniques()
        .filter_map(|t| {
            let found = found.remove(&t.concept_id)?;
            Some((t, found))
        })
        .collect();
    techniques.sort_by(|(ta, fa), (tb, fb)| {
        (
            fa.closest,
            ta.attack_id.is_none(),
            ta.attack_id.as_deref(),
            ta.concept_id.as_str(),
        )
            .cmp(&(
                fb.closest,
                tb.attack_id.is_none(),
                tb.attack_id.as_deref(),
                tb.concept_id.as_str(),
            ))
    });
    let is_apart = |id: &String| {
        let thing = intel.things.get(id);
        thing.is_some_and(|t| t.concept_id.is_none() || !t.is_live())
    };
    found.retain(|id, _| is_apart(id));

    let is_listed = |found: &Found| match found.closest {
        Closest::Direct | Closest::Campaign => true,
        Closest::Software => req.include_software_techniques,
        Closest::NamedTogether => req.include_named_together,
    };
    let shown: Vec<&Found> = techniques
        .iter()
        .map(|(_, f)| f)
        .chain(found.values())
        .filter(|f| is_listed(f))
        .collect();
    let two_sources = shown.iter().filter(|f| f.needs_two_sources).count();
    let named_together = shown.iter().any(|f| !f.named_together.is_empty());
    let attributions = hops.campaigns.values().chain(hops.attributed_to.values());
    let uses = shown.iter().map(|f| &f.used).chain(hops.software.values());
    let keys: BTreeSet<&str> = attributions
        .flat_map(Linked::keys)
        .chain(uses.flat_map(Uses::keys))
        .collect();
    let linked = hops
        .campaigns
        .keys()
        .chain(hops.attributed_to.keys())
        .chain(hops.attributed_from.keys())
        .chain(hops.software.keys())
        .chain(found.keys());
    let concept_ids: BTreeSet<String> = techniques
        .iter()
        .map(|(t, _)| t.concept_id.clone())
        .collect();
    let (references, said, held, attack, (mut says, reports)) = tokio::try_join!(
        references(graph, intel, &hops.known, linked),
        intel.said(graph, &keys),
        Held::read(graph, actor, point, &family, &concept_ids),
        attack_source(graph),
        theirs(graph, intel, subject.thing),
    )?;
    let mut apart: Vec<(&ThreatRef, Found)> = found
        .into_iter()
        .map(|(id, found)| Ok((reference(&references, &id)?, found)))
        .collect::<Result<_, DetectError>>()?;
    apart.sort_by(|a, b| (a.1.closest.cmp(&b.1.closest)).then_with(|| by_id(a.0, b.0)));
    let write = Write {
        intel,
        said,
        references: &references,
    };

    let mut by_attack = LinkCounts::default();
    let mut all = AllCounts::default();
    let mut listed = Vec::new();
    for (technique, found) in techniques {
        let technique = held.technique(technique);
        let status = technique.status;
        if let Some(closest) = found.closest_by_attack {
            count(&mut by_attack, closest, status);
        }
        match found.closest {
            Closest::NamedTogether => all.named_together.add(status),
            closest => count(&mut all.links, closest, status),
        }
        if !is_listed(&found) {
            continue;
        }
        let mut related = held.related(&technique.concept_id)?;
        related.retain(RelatedTechnique::is_held);
        listed.push(ThreatTechnique {
            used: write.used(&found.used),
            named_together: found.named_together,
            related_techniques: related,
            held: technique,
        });
    }
    let mut other_techniques = Vec::new();
    for (technique, found) in apart {
        let counts = &mut all.other_techniques;
        *match found.closest {
            Closest::Direct => &mut counts.direct,
            Closest::Campaign => &mut counts.campaigns,
            Closest::Software => &mut counts.software,
            Closest::NamedTogether => &mut counts.named_together,
        } += 1;
        if is_listed(&found) {
            other_techniques.push(OtherTechnique {
                id: technique.id.clone(),
                attack_id: technique.attack_id.clone(),
                name: technique.title.clone(),
                retired: technique.concept_id.is_some(),
                used: write.used(&found.used),
                named_together: found.named_together,
            });
        }
    }

    let shown: Vec<&HeldTechnique> = listed.iter().map(|t| &t.held).collect();
    let rules = held.rules(&shown)?;
    let procedures = held.procedures(&shown);

    let mut notes = held.notes();
    let OtherCounts {
        software,
        named_together: together,
        ..
    } = all.other_techniques;
    for (left_out, how, switch, is_on) in [
        (
            all.links.software.live + software,
            "known only through software",
            "include_software_techniques",
            req.include_software_techniques,
        ),
        (
            all.named_together.live + together,
            "only named together with this threat",
            "include_named_together",
            req.include_named_together,
        ),
    ] {
        if left_out > 0 && !is_on {
            let (s, are) = if left_out == 1 {
                ("", "is")
            } else {
                ("s", "are")
            };
            notes.push(format!(
                "{left_out} technique{s} {how} {are} not listed; {switch} lists them"
            ));
        }
    }
    if named_together {
        notes.push(NAMED_TOGETHER.into());
    }
    if listed.iter().any(|t| !t.related_techniques.is_empty()) {
        notes.push(NOT_THE_ONE_IN_THE_ROW.into());
    }
    if two_sources > 0 {
        notes.push(format!(
            "no source says every link between this threat and {two_sources} of the listed \
             techniques; each link names its own"
        ));
    }
    if !procedures.is_empty() {
        notes.push(NOT_ITS_PROCEDURES.into());
    }
    if !hops.campaigns.is_empty() {
        notes.push(NOT_IN_THE_OVERLAY.into());
    }
    let to = labels(&references, hops.attributed_to.keys());
    let from = labels(&references, hops.attributed_from.keys());
    if subject.kind == ThingKind::Campaign {
        if !to.is_empty() {
            notes.push(format!(
                "these techniques are listed for {to} too, under `campaigns`; what {to} uses \
                 itself is not listed here"
            ));
        }
    } else {
        for others in [to, from].iter().filter(|ids| !ids.is_empty()) {
            notes.push(format!(
                "attribution links this threat and {others}; what the one uses is not listed \
                 for the other"
            ));
        }
    }
    let (of_steps, other) = not_shown;
    let s = |n: usize| if n == 1 { "" } else { "s" };
    match other {
        0 => {}
        n => notes.push(format!(
            "the sources make {n} statement{} about this threat that this reply does not show: \
             it follows only what it uses and what is attributed; the `report` of each \
             source lists them",
            s(n)
        )),
    }
    match of_steps {
        0 => {}
        n => notes.push(format!(
            "the sources make {n} statement{} that link{} this threat to a step of an Attack \
             Flow; the `flow` of each source shows them",
            s(n),
            if n == 1 { "s" } else { "" }
        )),
    }
    notes.push(NOT_HOW.into());

    let mut threat = Threat {
        basis: ThreatBasis {
            claims: point.basis(),
            findings: point.basis(),
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
            sensors: ReferenceBasis::Current,
            sources: ReferenceBasis::Current,
        },
        withheld_sources: intel.withheld,
        threat: subject.shown,
        sources: vec![],
        reports,
        campaigns: write.attributed(&hops.campaigns)?,
        attributed_to: write.attributed(&hops.attributed_to)?,
        software: write.software(&hops.software)?,
        techniques: listed,
        other_techniques,
        rules,
        procedures,
        counts: ThreatCounts {
            attack: by_attack,
            all_sources: all,
        },
        notes,
    };
    threat.sources = reply_sources(&sources_in(&threat), intel, attack)
        .into_iter()
        .map(|source| ThreatSource {
            says: says.remove(&source.id),
            source,
        })
        .collect();
    Ok(threat)
}

/// The live adversary or software of ATT&CK with the concept id, STIX id or ATT&CK id `id`.
async fn target(graph: &dyn GraphReader, id: &str) -> Result<OverlayTarget, DetectError> {
    let attr = if id.contains('/') {
        "concept-id"
    } else {
        id_attribute(id)
    };
    resolve_user(graph, "id", attr, id)
        .await
        .map_err(|e| match e {
            DetectError::NotFound { id, .. } => DetectError::NotFound {
                resource: "threat".into(),
                message: format!("no threat has the id '{id}'; cyber_threats finds an id by name"),
                id,
            },
            other => other,
        })
}

/// What the sources have by the STIX id or ATT&CK id `id` that ATT&CK lacks, or else by the
/// record key `id`. An id that a source gives to one of ATT&CK's objects, and ATT&CK does not,
/// opens nothing: two sources could give it to two objects.
fn in_a_source<'a>(intel: &'a Intel, id: &str) -> Option<&'a Thing> {
    let has =
        |r: &RecordRow| r.stix_id.as_deref() == Some(id) || r.attack_id.as_deref() == Some(id);
    let mut lacking = intel.things.values().filter(|t| t.concept_id.is_none());
    lacking
        .find(|t| kind_of(t).is_some() && t.records.iter().any(has))
        .or_else(|| intel.thing_of(id))
        .filter(|t| t.concept_id.is_some() || kind_of(t).is_some())
}

/// The kind of threat that `thing` is, by its first record of such a kind.
fn kind_of(thing: &Thing) -> Option<StixKind> {
    let mut kinds = thing
        .records
        .iter()
        .filter_map(|r| StixKind::parse(&r.kind));
    kinds.find(|kind| kind.uses_techniques())
}

/// The threat of a reply.
struct Subject<'a> {
    shown: ThreatObject,
    kind: ThingKind,
    /// What the sources have of it.
    thing: Option<&'a Thing>,
}

impl<'a> Subject<'a> {
    /// ATT&CK's `target`, with a bounded title and description.
    async fn in_attack(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        target: &OverlayTarget,
    ) -> Result<Subject<'a>, DetectError> {
        let kind = StixKind::parse(&target.stix_type).ok_or_else(|| {
            DetectError::Malformed(format!("no kind of threat is a `{}`", target.stix_type))
        })?;
        let mut row = object(graph, kind, &target.concept_id).await?;
        row.description = row
            .description
            .map(|d| cut_chars(&d, MAX_DESCRIPTION_CHARS));
        let thing = intel.things.get(&target.concept_id);
        Ok(Subject {
            shown: ThreatObject::of(row, true, thing),
            kind: match kind {
                StixKind::Campaign => ThingKind::Campaign,
                StixKind::Malware | StixKind::Tool => ThingKind::Software,
                _ => ThingKind::Actor,
            },
            thing,
        })
    }

    /// `thing`, or the object of ATT&CK's that it is.
    async fn in_sources(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        thing: &'a Thing,
    ) -> Result<Subject<'a>, DetectError> {
        if let Some(concept_id) = &thing.concept_id {
            let target = target(graph, concept_id).await?;
            return Subject::in_attack(graph, intel, &target).await;
        }
        let kind = kind_of(thing).ok_or_else(|| {
            DetectError::Malformed(format!("'{}' is no kind of threat", thing.id))
        })?;
        Ok(Subject {
            shown: ThreatObject::of(row_of(thing, kind), false, Some(thing)),
            kind: thing.kind(),
            thing: Some(thing),
        })
    }
}

/// How one technique is linked to the threat.
struct Found<'a> {
    used: Uses<'a>,
    named_together: Vec<Named>,
    /// By anyone's word.
    closest: Closest,
    /// By links that ATT&CK alone states.
    closest_by_attack: Option<Closest>,
    /// No source states every link of any way to it.
    needs_two_sources: bool,
}

/// Every technique that is linked to the threat `id` or named together with it, by id.
fn found<'a>(intel: &Intel, hops: &mut Hops<'a>, id: &str) -> BTreeMap<String, Found<'a>> {
    let mut together = intel.named_with(id);
    together.retain(|other, _| {
        let thing = intel.things.get(*other);
        thing.is_some_and(|t| t.kind() == ThingKind::Technique)
    });
    let mut used = std::mem::take(&mut hops.techniques);
    for technique in together.keys() {
        used.entry(technique.to_string()).or_default();
    }
    used.into_iter()
        .filter_map(|(technique, used)| {
            let named = together
                .get(technique.as_str())
                .map_or(&[][..], Vec::as_slice);
            let named_together = only_named(named, used.direct.as_ref());
            let ways = hops.ways(&used);
            let closest = ways.iter().map(|(hop, _)| *hop).min();
            let by_attack = ways.iter().filter(|(_, by)| by.contains(ATTACK));
            let closest_by_attack = by_attack.map(|(hop, _)| *hop).min();
            let needs_two_sources = !ways.is_empty() && ways.iter().all(|(_, by)| by.is_empty());
            let named = (!named_together.is_empty()).then_some(Closest::NamedTogether);
            let found = Found {
                closest: closest.or(named)?,
                closest_by_attack,
                needs_two_sources,
                used,
                named_together,
            };
            Some((technique, found))
        })
        .collect()
}

/// Counts one technique that is `closest` and has `status`.
fn count(counts: &mut LinkCounts, closest: Closest, status: CellStatus) {
    match closest {
        Closest::Direct => counts.direct.add(status),
        Closest::Campaign => counts.campaigns.add(status),
        Closest::Software => counts.software.add(status),
        Closest::NamedTogether => {}
    }
}

/// How many statements about `thing` are in none of the links that `hops` follows, such as who
/// uses a piece of software, or whom a group targets: those about a step of a flow, and the
/// others.
fn not_shown(intel: &Intel, hops: &Hops<'_>, thing: &Thing) -> (usize, usize) {
    let followed: BTreeSet<&str> = hops.statements().map(|s| s.key.as_str()).collect();
    let is_it = |key: &str| intel.thing_of(key).is_some_and(|t| t.id == thing.id);
    let mut of_steps = 0usize;
    let mut other = 0usize;
    for s in &intel.statements {
        if (is_it(&s.subject) || is_it(&s.object)) && !followed.contains(s.key.as_str()) {
            if intel.is_of_a_step(s) {
                of_steps += 1;
            } else {
                other += 1;
            }
        }
    }
    (of_steps, other)
}

/// Writes links as a reply shows them.
struct Write<'a> {
    intel: &'a Intel,
    said: BTreeMap<String, StatementDetails>,
    references: &'a BTreeMap<String, ThreatRef>,
}

impl Write<'_> {
    fn through(&self, links: &BTreeMap<String, Linked<'_>>) -> Vec<Via> {
        links
            .iter()
            .map(|(id, linked)| Via {
                id: id.clone(),
                link: linked.link(self.intel, &self.said),
            })
            .collect()
    }

    fn used(&self, uses: &Uses<'_>) -> ThreatUse {
        let direct = uses.direct.as_ref();
        ThreatUse {
            direct: direct.map(|linked| linked.link(self.intel, &self.said)),
            campaigns: self.through(&uses.campaigns),
            software: self.through(&uses.software),
        }
    }

    fn attributed(
        &self,
        links: &BTreeMap<String, Linked<'_>>,
    ) -> Result<Vec<AttributedRef>, DetectError> {
        let mut all = links
            .iter()
            .map(|(id, linked)| {
                Ok(AttributedRef {
                    threat: reference(self.references, id)?.clone(),
                    link: linked.link(self.intel, &self.said),
                })
            })
            .collect::<Result<Vec<_>, DetectError>>()?;
        all.sort_by(|a, b| by_id(&a.threat, &b.threat));
        Ok(all)
    }

    fn software(
        &self,
        software: &BTreeMap<String, Uses<'_>>,
    ) -> Result<Vec<ThreatSoftware>, DetectError> {
        let mut all = software
            .iter()
            .map(|(id, uses)| {
                let ThreatUse {
                    direct, campaigns, ..
                } = self.used(uses);
                Ok(ThreatSoftware {
                    software: reference(self.references, id)?.clone(),
                    used_by: UsedBy { direct, campaigns },
                })
            })
            .collect::<Result<Vec<_>, DetectError>>()?;
        all.sort_by(|a, b| by_id(&a.software, &b.software));
        Ok(all)
    }
}

/// What each source calls `thing`, by source, and the reports that name it.
async fn theirs(
    graph: &dyn GraphReader,
    intel: &Intel,
    thing: Option<&Thing>,
) -> Result<(BTreeMap<String, Says>, Vec<ThreatReport>), DetectError> {
    let Some(thing) = thing else {
        return Ok((BTreeMap::new(), vec![]));
    };
    let mut reports = intel.naming(&thing.id);
    reports.retain(|r| r.is_report());
    reports.sort_by_key(|r| (&r.source, r.id()));
    let described = reports.iter().copied().chain(&thing.records);
    let keys: BTreeSet<&str> = described.map(|r| r.key.as_str()).collect();
    let mut details: BTreeMap<String, RecordDetails> = intel.described(graph, &keys).await?;

    let mut says = BTreeMap::new();
    for source in thing.sources() {
        let records = || thing.records.iter().filter(|r| r.source == source);
        let Some(first) = records().next() else {
            continue;
        };
        let title = records().find_map(|r| r.title.as_deref());
        let mut seen: BTreeSet<String> = title.map(str::to_lowercase).into_iter().collect();
        let names = thing.names().filter(|(_, by)| *by == source);
        let quote = records().find_map(|r| details.get(&r.key)?.description.as_deref());
        let said = Says {
            kind: first.kind.clone(),
            title: title.map(|t| cut_chars(t, MAX_NAME_CHARS)),
            also_known_as: names
                .filter(|(name, _)| seen.insert(name.to_lowercase()))
                .take(MAX_SAID_NAMES)
                .map(|(name, _)| cut_chars(name, MAX_NAME_CHARS))
                .collect(),
            quote: quote.map(|q| cut_chars(q, MAX_QUOTE_CHARS)),
        };
        says.insert(source.to_string(), said);
    }
    let reports = reports
        .into_iter()
        .map(|report| {
            let details = details.remove(&report.key).unwrap_or_default();
            ThreatReport {
                source: report.source.clone(),
                id: report.id().to_string(),
                kind: report.kind.clone(),
                scope: scope_of(report),
                title: report
                    .title
                    .as_deref()
                    .map(|t| cut_chars(t, MAX_NAME_CHARS)),
                author: details.author.map(|a| cut_chars(&a, MAX_NAME_CHARS)),
                published: details.published,
            }
        })
        .collect();
    Ok((says, reports))
}

/// Every source that `threat` names.
fn sources_in(threat: &Threat) -> BTreeSet<String> {
    let mut ids: BTreeSet<String> = threat.threat.sources.iter().cloned().collect();
    ids.extend(threat.reports.iter().map(|r| r.source.clone()));
    let attributed = threat.campaigns.iter().chain(&threat.attributed_to);
    ids.extend(attributed.flat_map(|a| sources_of(&a.link)));
    for UsedBy { direct, campaigns } in threat.software.iter().map(|s| &s.used_by) {
        ids.extend(direct.iter().flat_map(sources_of));
        ids.extend(campaigns.iter().flat_map(|via| sources_of(&via.link)));
    }
    let listed = threat.techniques.iter();
    let listed = listed.map(|t| (&t.used, &t.named_together));
    let other = threat.other_techniques.iter();
    for (used, named) in listed.chain(other.map(|t| (&t.used, &t.named_together))) {
        ids.extend(used.direct.iter().flat_map(sources_of));
        let through = used.campaigns.iter().chain(&used.software);
        ids.extend(through.flat_map(|via| sources_of(&via.link)));
        ids.extend(named.iter().map(|n| n.source.clone()));
    }
    ids
}

fn reference<'a>(
    references: &'a BTreeMap<String, ThreatRef>,
    id: &str,
) -> Result<&'a ThreatRef, DetectError> {
    let found = references.get(id);
    found.ok_or_else(|| DetectError::Malformed(format!("the linked object '{id}' has no row")))
}

/// How a note names `ids`: by ATT&CK's own ids, since a title or a source's id is text from a
/// file and a note is this reply's own words. Those that ATT&CK lacks are counted.
fn labels<'a>(
    references: &BTreeMap<String, ThreatRef>,
    ids: impl Iterator<Item = &'a String>,
) -> String {
    let mut all: Vec<&ThreatRef> = ids.filter_map(|id| references.get(id)).collect();
    all.sort_by(|a, b| by_id(a, b));
    let mut labels: Vec<String> = Vec::new();
    let mut theirs = 0usize;
    for r in all {
        if r.concept_id.is_some() {
            labels.push(r.attack_id.as_ref().unwrap_or(&r.id).clone());
        } else {
            theirs += 1;
        }
    }
    if theirs > 0 {
        labels.push(format!("{theirs} that ATT&CK does not have"));
    }
    labels.join(", ")
}

/// By ATT&CK id, then those without one by id.
pub(super) fn by_id(a: &ThreatRef, b: &ThreatRef) -> std::cmp::Ordering {
    (a.attack_id.is_none(), a.attack_id.as_deref(), a.id.as_str()).cmp(&(
        b.attack_id.is_none(),
        b.attack_id.as_deref(),
        b.id.as_str(),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::testing::ScriptedReader;
    use super::*;
    use serde_json::{Value, json};

    /// The replies to every read of a group `title` that uses `techniques` techniques itself,
    /// with no campaign, software, claim, procedure or sensor.
    fn replies(techniques: usize, title: &str, description: &str) -> Vec<Vec<Value>> {
        let id = "stix/intrusion-set/g";
        let of = |n: usize| format!("stix/attack-pattern/{n}");
        let used = |n| json!({ "user": id, "concept_id": of(n), "attack_id": null, "title": null });
        let stored = |n| json!({ "concept_id": of(n), "attack_id": format!("T{n}"), "name": "N", "platforms": [] });
        vec![
            vec![
                json!({ "concept_id": id, "type": "intrusion-set", "attack_id": "G1",
                         "name": title, "stix_id": null, "revoked": null, "deprecated": null,
                         "retired_at": null, "replaced_by": [] }),
            ],
            vec![], // sources
            vec![json!({ "concept_id": id, "title": title, "attack_id": "G1" })],
            vec![
                json!({ "concept_id": id, "description": description, "tactics": [],
                         "parent": [], "replaced_by": [] }),
            ],
            vec![], // attributed to it
            vec![], // it is attributed to
            vec![], // software
            (0..techniques).map(used).collect(),
            vec![], // sub-techniques
            (0..techniques).map(stored).collect(),
            vec![json!({ "platform": "Windows" })],
            vec![], // detection strategies
            vec![], // findings
            vec![], // procedures
            vec![], // claims that name one
            vec![], // claims
            vec![], // analytics
            vec![], // collections
        ]
    }

    async fn run(graph: &ScriptedReader) -> Threat {
        let req = ThreatRequest::new("G1".into(), false, false).expect("request");
        let now = chrono::Utc::now();
        let point = BitemporalPoint::Present { now };
        let reply = threat(
            graph,
            Access::Unrestricted,
            &ActorId::new("ann"),
            &point,
            &req,
        )
        .await;
        reply.expect("a threat")
    }

    /// catches: a read for each technique, which a group of hundreds would wait for.
    #[tokio::test]
    async fn the_reads_do_not_grow_with_the_techniques() {
        let mut calls = Vec::new();
        for techniques in [2, 20] {
            let graph = ScriptedReader::batched(replies(techniques, "A Group", ""));
            assert_eq!(run(&graph).await.techniques.len(), techniques);
            calls.push(graph.calls().len());
        }
        assert_eq!(calls[0], calls[1]);
    }

    /// catches: a cut inside a character, which panics, and a reply without a bound.
    #[tokio::test]
    async fn long_text_is_cut_by_characters() {
        let graph = ScriptedReader::batched(replies(1, &"é".repeat(201), &"é".repeat(2001)));
        let shown = run(&graph).await.threat;
        assert_eq!(shown.title, Some("é".repeat(200)));
        assert_eq!(shown.description, Some("é".repeat(2000)));
    }
}
