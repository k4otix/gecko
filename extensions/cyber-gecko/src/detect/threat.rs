//! One adversary or piece of software, with what is held here for each of its techniques.
//!
//! The links come from ATT&CK or another source, and every link keeps how it was made: what
//! the threat does itself, what a campaign attributed to it did, and what only its software
//! can do are never merged. The rest is joined from the parts of the other reads: the
//! procedures with their claims and findings ([`StoredProcedures`]), the telemetry evaluation
//! and the matrix's [`roll_up`].

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use super::catalog::{cut_chars, object};
use super::detections::check_status;
use super::hops::{Closest, Hops, Uses, references};
use super::links::{
    ATTACK, Linked, MAX_QUOTE_CHARS, attack_source, only_named, reply_sources, sources_of,
};
use super::matrix::{
    LiveTechnique, claim_order, coverage_notes, live_sub_techniques, live_techniques, roll_up,
};
use super::neighborhood::titles;
use super::overlay::{OverlayTarget, id_attribute, resolve_user};
use super::procedures_read::StoredProcedures;
use super::request::MAX_NAME_CHARS;
use super::telemetry::{PairTelemetry, PlatformStatus, declared_platforms, telemetry};
use super::threats::row_of;
use super::{
    AllCounts, AttributedRef, CellStatus, DetectError, LinkCounts, Named, OtherCounts,
    OtherTechnique, Pair, PlatformCheck, ReferenceBasis, RuleRef, Says, StixKind, Threat,
    ThreatBasis, ThreatClaim, ThreatCounts, ThreatObject, ThreatProcedure, ThreatRef, ThreatReport,
    ThreatRequest, ThreatSoftware, ThreatSource, ThreatTechnique, ThreatUse, UsedBy, Via,
    has_detection_strategies,
};
use crate::intel::read::{
    Access, Intel, RecordDetails, RecordRow, StatementDetails, Thing, ThingKind,
};

/// The most names that a reply shows of those a source gives a threat.
const MAX_SAID_NAMES: usize = 10;

/// The longest description a threat shows, in characters.
const MAX_DESCRIPTION_CHARS: usize = 2000;

const NO_STRATEGIES: &str = "the synced ATT&CK has no detection strategies (v18 or later has them), \
     so no sensor can be judged and every claimed technique is unassessed";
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
    let in_attack = match target(graph, &req.id).await {
        Err(missing @ DetectError::NotFound { .. }) => Err(missing),
        other => Ok(other?),
    };
    let intel = Intel::read(graph, access).await?;
    let subject = match in_attack {
        Ok(target) => Subject::in_attack(graph, &intel, &target).await?,
        Err(missing) => {
            let thing = in_a_source(&intel, &req.id).ok_or(missing)?;
            Subject::in_sources(graph, &intel, thing).await?
        }
    };
    let id = &subject.shown.id;
    let mut hops = Hops::read(graph, &intel, id, subject.kind).await?;

    let mut found = found(&intel, &mut hops, id);
    let mut parents: BTreeMap<String, String> =
        live_sub_techniques(graph).await?.into_iter().collect();
    let mut techniques: Vec<(LiveTechnique, Found)> = live_techniques(graph)
        .await?
        .into_iter()
        .filter_map(|t| {
            let found = found.remove(&t.concept_id)?;
            Some((t, found))
        })
        .collect();
    let order = |(t, found): &(LiveTechnique, Found)| {
        let id = t.attack_id.clone();
        (found.closest, id.is_none(), id, t.concept_id.clone())
    };
    techniques.sort_by_cached_key(order);
    let is_apart = |id: &String| {
        let thing = intel.things.get(id);
        thing.is_some_and(|t| t.concept_id.is_none() || !t.is_live())
    };
    found.retain(|id, _| is_apart(id));

    let linked = hops.campaigns.keys().chain(hops.attributed_to.keys());
    let linked = linked.chain(hops.attributed_from.keys());
    let linked = linked.chain(hops.software.keys()).chain(found.keys());
    let references = references(graph, &intel, &hops.known, linked).await?;
    let mut apart: Vec<(&ThreatRef, Found)> = found
        .into_iter()
        .map(|(id, found)| Ok((reference(&references, &id)?, found)))
        .collect::<Result<_, DetectError>>()?;
    apart.sort_by(|a, b| (a.1.closest.cmp(&b.1.closest)).then_with(|| by_id(a.0, b.0)));

    let is_listed = |found: &Found| match found.closest {
        Closest::Direct | Closest::Campaign => true,
        Closest::Software => req.include_software_techniques,
        Closest::NamedTogether => req.include_named_together,
    };
    let shown = techniques.iter().map(|(_, f)| f);
    let shown: Vec<&Found> = shown
        .chain(apart.iter().map(|(_, f)| f))
        .filter(|f| is_listed(f))
        .collect();
    let two_sources = shown.iter().filter(|f| f.needs_two_sources).count();
    let named_together = shown.iter().any(|f| !f.named_together.is_empty());
    let attributions = hops.campaigns.values().chain(hops.attributed_to.values());
    let uses = shown.iter().map(|f| &f.used).chain(hops.software.values());
    let keys = attributions.flat_map(Linked::keys);
    let keys: BTreeSet<&str> = keys.chain(uses.flat_map(Uses::keys)).collect();
    let write = Write {
        intel: &intel,
        said: intel.said(graph, &keys).await?,
        references: &references,
    };

    let declared = declared_platforms(graph).await?;
    let strategies = has_detection_strategies(graph).await?;
    let stored = StoredProcedures::read(graph, actor, point).await?;
    let mut claims = claims_by_technique(&stored);
    let pairs: BTreeSet<Pair> = techniques
        .iter()
        .flat_map(|(t, _)| declared.iter().map(|p| (t.concept_id.clone(), p.clone())))
        .collect();
    let judged = telemetry(graph, &pairs, &declared).await?;

    let mut by_attack = LinkCounts::default();
    let mut all = AllCounts::default();
    let mut listed = Vec::new();
    for (technique, found) in techniques {
        let claims = claims.remove(&technique.concept_id).unwrap_or_default();
        let on: Vec<(&String, PlatformStatus)> = declared
            .iter()
            .map(|p| (p, status_on(&judged, &technique.concept_id, p)))
            .collect();
        let status = if claims.is_empty() {
            CellStatus::Undetected
        } else {
            roll_up(on.iter().map(|(_, status)| *status))
        };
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
        listed.push(ThreatTechnique {
            procedures: tied(&stored, &technique),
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
            parent: parents.remove(&technique.concept_id),
            concept_id: technique.concept_id,
            attack_id: technique.attack_id,
            name: technique.name.map(|n| cut_chars(&n, MAX_NAME_CHARS)),
            used: write.used(&found.used),
            named_together: found.named_together,
            status,
            claims,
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

    let rules = rules(graph, &listed).await?;
    let procedures = procedures(&stored, &listed);
    let attack = attack_source(graph).await?;
    let (mut says, reports) = theirs(graph, &intel, subject.thing).await?;

    let mut notes = coverage_notes(None, &declared, None);
    if !strategies {
        notes.push(NO_STRATEGIES.into());
    }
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
    match subject.thing.map_or(0, |thing| not_shown(&intel, thing)) {
        0 => {}
        n => notes.push(format!(
            "the sources make {n} statement{} about this threat that this reply does not show: \
             it follows only what is used and what is attributed",
            if n == 1 { "" } else { "s" }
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
    threat.sources = reply_sources(&sources_in(&threat), &intel, attack)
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

/// How many statements about `thing` neither say what is used nor what is attributed, or link
/// it to something that is neither a threat nor a technique.
fn not_shown(intel: &Intel, thing: &Thing) -> usize {
    let is_followed = |key: &str| {
        let other = intel.thing_of(key);
        other.is_some_and(|t| t.kind() != ThingKind::Other)
    };
    let about = intel.statements.iter().filter(|s| {
        let ends = [&s.subject, &s.object];
        ends.iter()
            .any(|key| intel.thing_of(key).is_some_and(|t| t.id == thing.id))
    });
    about
        .filter(|s| {
            let verb = matches!(s.verb.as_str(), "uses" | "attributed-to");
            !(verb && is_followed(&s.subject) && is_followed(&s.object))
        })
        .count()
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
    let (ours, theirs): (Vec<&ThreatRef>, Vec<&ThreatRef>) =
        all.into_iter().partition(|r| r.concept_id.is_some());
    let mut labels: Vec<String> = ours
        .iter()
        .map(|r| r.attack_id.as_ref().unwrap_or(&r.id).clone())
        .collect();
    if !theirs.is_empty() {
        labels.push(format!("{} that ATT&CK does not have", theirs.len()));
    }
    labels.join(", ")
}

/// By ATT&CK id, then those without one by id.
fn by_id(a: &ThreatRef, b: &ThreatRef) -> std::cmp::Ordering {
    let key = |r: &ThreatRef| (r.attack_id.is_none(), r.attack_id.clone(), r.id.clone());
    key(a).cmp(&key(b))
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

/// The procedures tied to `technique`, by concept id.
fn tied(stored: &StoredProcedures, technique: &LiveTechnique) -> Vec<String> {
    let concept_ids = BTreeSet::from([technique.concept_id.clone()]);
    let attack_id = technique.attack_id.as_deref().unwrap_or_default();
    let rows = stored.rows().iter();
    rows.filter(|p| stored.ties(p, &concept_ids, attack_id))
        .map(|p| p.concept_id.clone())
        .collect()
}

/// The rules that claim one of `techniques`, by concept id.
async fn rules(
    graph: &dyn GraphReader,
    techniques: &[ThreatTechnique],
) -> Result<Vec<RuleRef>, DetectError> {
    let claims = techniques.iter().flat_map(|t| &t.claims);
    let ids: BTreeSet<String> = claims.map(|c| c.claim.logic_id.clone()).collect();
    let mut titles = titles(graph, ids.iter()).await?;
    ids.into_iter()
        .map(|id| {
            let rule = titles.remove(&id).ok_or_else(|| {
                DetectError::Malformed(format!("the rule '{id}' has no concept row"))
            })?;
            Ok(RuleRef {
                concept_id: id,
                title: rule.title.map(|t| cut_chars(&t, MAX_NAME_CHARS)),
            })
        })
        .collect()
}

/// The procedures tied to one of `techniques`, by concept id.
fn procedures(stored: &StoredProcedures, techniques: &[ThreatTechnique]) -> Vec<ThreatProcedure> {
    let tied: BTreeSet<&String> = techniques.iter().flat_map(|t| &t.procedures).collect();
    let rows = stored.rows().iter();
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
