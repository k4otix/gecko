//! The adversaries and software that a name finds or that use one technique.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use gecko_extension_api::GraphReader;

use super::catalog::{cut_chars, enrich, key_of, matches_q, matches_stix_id, scan};
use super::hops::references;
use super::links::{ATTACK, Linked, Stated, attack_source, only_named, reply_sources, sources_of};
use super::procedures_read::no_technique;
use super::request::{MAX_NAME_CHARS, MAX_OTHER_NAMES};
use super::{
    CatalogKey, DetectError, Named, RowUse, StixKind, StixRow, ThreatObject, ThreatRow, Threats,
    ThreatsRequest, ThroughCampaign, field, live, live_replacements, read, read_rows,
    retired_technique_message,
};
use crate::intel::read::{Access, Intel, RecordRow, Thing, ThingKind};
use crate::procedures::resolve_techniques;

/// The threats that `req` selects, the closest matches first, as ATT&CK and the sources that
/// `access` allows have them. A group or threat actor uses a technique when it does so itself
/// or a live campaign attributed to it does; what only its software can do is not its own use,
/// and selects the software alone. Refuses a technique that is unknown or no longer live,
/// which an empty list would hide.
pub async fn threats(
    graph: &dyn GraphReader,
    access: Access,
    req: &ThreatsRequest,
) -> Result<Threats, DetectError> {
    let intel = Intel::read(graph, access).await?;
    let users = match &req.technique {
        None => None,
        Some(id) => {
            let technique = live_technique(graph, id).await?;
            Some(Users::read(graph, &intel, &technique).await?)
        }
    };
    let mut found: Vec<Found> = Vec::new();
    let mut only_named = 0;
    for candidate in candidates(graph, &intel, req).await? {
        let Some(found_as) = candidate.found(req) else {
            continue;
        };
        if let Some(users) = &users {
            let id = &candidate.row.concept_id;
            let together = users.named_together(id);
            if !users.used.contains_key(id) {
                if together.is_empty() {
                    continue;
                }
                only_named += 1;
                if !req.include_named_together {
                    continue;
                }
            }
        }
        found.push(Found {
            candidate,
            found_as,
        });
    }
    let last = |f: &Found| {
        let users = users.as_ref();
        users.is_some_and(|u| !u.used.contains_key(&f.candidate.row.concept_id))
    };
    found.sort_by_cached_key(|f| {
        let key = &f.found_as.key;
        (last(f), key.rank, !f.candidate.in_attack, key.clone())
    });
    let total = found.len() as u64;
    found.truncate(req.limit.get());

    let used = |f: &Found| users.as_ref()?.used.get(&f.candidate.row.concept_id);
    let keys: BTreeSet<&str> = found.iter().filter_map(used).flat_map(Use::keys).collect();
    let details = intel.said(graph, &keys).await?;
    let campaigns = found
        .iter()
        .filter_map(used)
        .flat_map(|u| u.campaigns.keys());
    let campaigns: BTreeSet<&String> = campaigns.collect();
    let named = references(graph, &intel, &BTreeMap::new(), campaigns.into_iter()).await?;
    let uses: Vec<(Option<RowUse>, Vec<Named>)> = found
        .iter()
        .map(|f| {
            let shown = used(f).map(|used| RowUse {
                direct: used.direct.as_ref().map(|by| by.link(&intel, &details)),
                campaigns: used
                    .campaigns
                    .iter()
                    .map(|(id, (uses, attributed))| ThroughCampaign {
                        id: id.clone(),
                        attack_id: named.get(id).and_then(|c| c.attack_id.clone()),
                        title: named.get(id).and_then(|c| c.title.clone()),
                        link: uses.link(&intel, &details),
                        attributed: attributed.link(&intel, &details),
                    })
                    .collect(),
            });
            let id = &f.candidate.row.concept_id;
            let together = users.as_ref().map(|u| u.named_together(id));
            (shown, together.unwrap_or_default())
        })
        .collect();

    let mut rows = Vec::new();
    let mut rest = Vec::new();
    for f in found {
        rows.push(f.candidate.row);
        rest.push((f.candidate.thing, f.candidate.in_attack, f.found_as));
    }
    enrich(graph, &mut rows).await?;
    let threats: Vec<ThreatRow> = rows
        .into_iter()
        .zip(rest)
        .zip(uses)
        .map(
            |((mut row, (thing, in_attack, found_as)), (used, together))| {
                row.description = None;
                ThreatRow {
                    object: ThreatObject::of(row, in_attack, thing),
                    matched_name: found_as.name.map(|n| cut_chars(&n, MAX_NAME_CHARS)),
                    matched_in: found_as.by,
                    used,
                    named_together: together,
                }
            },
        )
        .collect();

    let attack = attack_source(graph).await?;
    let named: BTreeSet<String> = threats.iter().flat_map(sources_in).collect();
    Ok(Threats {
        total,
        withheld_sources: intel.withheld,
        sources: reply_sources(&named, &intel, attack),
        named_together_only: users.is_some().then_some(only_named),
        threats,
    })
}

/// Every source that `row` names.
fn sources_in(row: &ThreatRow) -> Vec<String> {
    let mut ids = row.object.sources.clone();
    ids.extend(row.matched_in.clone());
    ids.extend(row.named_together.iter().map(|n| n.source.clone()));
    if let Some(used) = &row.used {
        ids.extend(used.direct.iter().flat_map(sources_of));
        for campaign in &used.campaigns {
            ids.extend(sources_of(&campaign.link));
            ids.extend(sources_of(&campaign.attributed));
        }
    }
    ids
}

/// A threat that may be selected.
struct Candidate<'a> {
    /// What ATT&CK has of it, or the same made of the sources' records, whose `concept_id` is
    /// then the thing's id.
    row: StixRow,
    in_attack: bool,
    /// ATT&CK's other names.
    names: Vec<String>,
    thing: Option<&'a Thing>,
}

/// How a search found a candidate.
struct FoundAs {
    key: CatalogKey,
    /// The other name that matched, and the source that uses it when ATT&CK does not.
    name: Option<String>,
    by: Option<String>,
}

struct Found<'a> {
    candidate: Candidate<'a>,
    found_as: FoundAs,
}

/// Every threat of the kinds that `req` asks for, whatever its name.
async fn candidates<'a>(
    graph: &dyn GraphReader,
    intel: &'a Intel,
    req: &ThreatsRequest,
) -> Result<Vec<Candidate<'a>>, DetectError> {
    let filter = &req.filter;
    let mut all: Vec<Candidate> = scan(graph, &filter.kinds)
        .await?
        .into_iter()
        .filter(|(row, _)| filter.include_retired || row.live)
        .map(|(row, names)| Candidate {
            thing: intel.things.get(&row.concept_id),
            row,
            in_attack: true,
            names,
        })
        .collect();
    let theirs = intel.things.values().filter(|t| t.concept_id.is_none());
    for thing in theirs {
        let kinds = || {
            thing
                .records
                .iter()
                .filter_map(|r| StixKind::parse(&r.kind))
        };
        if kinds().any(|kind| filter.kinds.contains(&kind))
            && let Some(kind) = kinds().next()
        {
            all.push(Candidate {
                row: row_of(thing, kind),
                in_attack: false,
                names: vec![],
                thing: Some(thing),
            });
        }
    }
    Ok(all)
}

/// A row for `thing`, which ATT&CK lacks.
pub(super) fn row_of(thing: &Thing, kind: StixKind) -> StixRow {
    let title = thing.title();
    let mut seen: HashSet<String> = title.map(str::to_lowercase).into_iter().collect();
    let names = thing.names().map(|(name, _)| name);
    let stix_ids = thing.records.iter().filter_map(|r| r.stix_id.as_ref());
    StixRow {
        concept_id: thing.id.clone(),
        kind,
        attack_id: thing.attack_id().map(String::from),
        retired_attack_id: None,
        stix_id: stix_ids.min().cloned(),
        title: title.map(String::from),
        also_known_as: names
            .filter(|name| seen.insert(name.to_lowercase()))
            .take(MAX_OTHER_NAMES)
            .map(|name| cut_chars(name, MAX_NAME_CHARS))
            .collect(),
        matched_name: None,
        description: None,
        live: true,
        revoked: false,
        deprecated: false,
        retired_at: None,
        platforms: vec![],
        tactics: vec![],
        parent: None,
        replaced_by: None,
    }
}

impl Candidate<'_> {
    /// How `req`'s text finds it, or none when it does not.
    fn found(&self, req: &ThreatsRequest) -> Option<FoundAs> {
        let (q, include_retired) = (req.filter.q.as_deref(), req.filter.include_retired);
        let records = || self.thing.iter().flat_map(|t| &t.records);
        let theirs = || self.thing.iter().flat_map(|t| t.names());
        let mut names = self.names.clone();
        names.extend(theirs().map(|(name, _)| name.to_string()));
        let mut key = key_of(&self.row, &names, q, include_retired);
        let mut found = FoundAs {
            key: key.clone(),
            name: None,
            by: None,
        };
        let Some(q) = q else { return Some(found) };

        let is = |id: &Option<String>| id.as_ref().is_some_and(|id| id.to_lowercase() == q);
        if records().any(|r| is(&r.stix_id) || is(&r.attack_id)) {
            key.rank = 0;
        }
        found.key = key;
        let has = |text: &str| text.to_lowercase().contains(q);
        let by_id = || {
            records().any(|r| {
                r.stix_id.as_ref().is_some_and(|id| matches_stix_id(id, q))
                    || r.attack_id.as_deref().is_some_and(has)
            })
        };
        if matches_q(&self.row, q, include_retired) {
            return Some(found);
        }
        if let Some(name) = self.names.iter().find(|name| has(name)) {
            found.name = Some(name.clone());
            return Some(found);
        }
        if by_id() {
            return Some(found);
        }
        let (name, source) = theirs().find(|(name, _)| has(name))?;
        found.name = Some(name.to_string());
        found.by = Some(source.to_string());
        Some(found)
    }
}

impl ThreatObject {
    /// What a reply shows of `row`, which ATT&CK has or which [`row_of`] made of `thing`.
    pub(super) fn of(row: StixRow, in_attack: bool, thing: Option<&Thing>) -> ThreatObject {
        let sources = thing.iter().flat_map(|t| t.sources()).map(String::from);
        ThreatObject {
            id: row.concept_id.clone(),
            concept_id: in_attack.then_some(row.concept_id),
            kind: row.kind,
            attack_id: row.attack_id,
            retired_attack_id: row.retired_attack_id,
            stix_id: row.stix_id,
            title: row.title.map(|t| cut_chars(&t, MAX_NAME_CHARS)),
            also_known_as: row.also_known_as,
            description: row.description,
            live: row.live,
            revoked: row.revoked,
            deprecated: row.deprecated,
            retired_at: row.retired_at,
            platforms: row.platforms,
            replaced_by: row.replaced_by,
            sources: in_attack
                .then(|| ATTACK.to_string())
                .into_iter()
                .chain(sources)
                .collect(),
        }
    }
}

/// The concept id of the live technique with the ATT&CK id `id`.
async fn live_technique(graph: &dyn GraphReader, id: &str) -> Result<String, DetectError> {
    let found = resolve_techniques(graph, &BTreeSet::from([id.to_string()])).await?;
    let technique = found.into_values().next().ok_or_else(|| no_technique(id))?;
    let first = technique.concept_ids.first().cloned();
    match first {
        Some(concept_id) if technique.live => Ok(concept_id),
        _ => {
            let by = live_replacements(graph, &technique.concept_ids, "attack-pattern").await?;
            Err(DetectError::invalid(
                "technique",
                retired_technique_message(
                    id,
                    &by.into_values().collect(),
                    "ask for that technique instead",
                ),
            ))
        }
    }
}

/// How a threat uses one technique.
#[derive(Default)]
struct Use<'a> {
    direct: Option<Linked<'a>>,
    /// By the campaign's id: who says that it used the technique, and who that it is the
    /// threat's.
    campaigns: BTreeMap<String, (Linked<'a>, Linked<'a>)>,
}

impl<'a> Use<'a> {
    fn keys(&self) -> impl Iterator<Item = &'a str> {
        let through = self.campaigns.values().flat_map(|(a, b)| [a, b]);
        self.direct.iter().chain(through).flat_map(Linked::keys)
    }
}

/// Who uses one technique, and who is only named together with it, by id.
struct Users<'a> {
    used: BTreeMap<String, Use<'a>>,
    together: BTreeMap<&'a str, Vec<&'a RecordRow>>,
}

impl<'a> Users<'a> {
    /// Those of the technique with the concept id `technique`.
    async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        technique: &str,
    ) -> Result<Users<'a>, DetectError> {
        let mut direct: BTreeMap<String, Linked> = BTreeMap::new();
        let query = "given $t: string; \
             match uses (user: $u, used: $o); $o has concept-id $oc; $oc == $t; \
             fetch { \"user\": $u.concept-id };";
        for row in read(graph, query, &["t"], &[technique]).await? {
            direct.entry(field(&row, "user")?).or_default().attack = true;
        }
        let uses = Stated::of(intel, "uses");
        for (user, statement) in uses.to.get(technique).into_iter().flatten() {
            let linked = direct.entry(user.id.clone()).or_default();
            linked.stated.push(statement);
        }

        // Each campaign that uses it, with each actor it is attributed to.
        let mut attributed: BTreeMap<(String, String), Linked> = BTreeMap::new();
        let query = format!(
            "given $u: string; \
             match $c isa campaign, has concept-id $cc; $cc == $u; {} \
                   attributed-to (attributee: $c, actor: $a); {} \
             fetch {{ \"user\": $a.concept-id, \"campaign\": $cc }};",
            live("c"),
            live("a"),
        );
        let users: Vec<Vec<&str>> = direct.keys().map(|id| vec![id.as_str()]).collect();
        for row in read_rows(graph, &query, &["u"], &users).await? {
            let ends = (field(&row, "campaign")?, field(&row, "user")?);
            attributed.entry(ends).or_default().attack = true;
        }
        let attributions = Stated::of(intel, "attributed-to");
        for campaign in direct.keys() {
            let is_campaign = |id: &String| {
                let thing = intel.things.get(id);
                thing.is_some_and(|t| t.kind() == ThingKind::Campaign && t.is_live())
            };
            let to = attributions.from.get(campaign.as_str());
            for (actor, statement) in to.filter(|_| is_campaign(campaign)).into_iter().flatten() {
                if actor.kind() == ThingKind::Actor && actor.is_live() {
                    let ends = (campaign.clone(), actor.id.clone());
                    attributed.entry(ends).or_default().stated.push(statement);
                }
            }
        }

        let mut used: BTreeMap<String, Use> = BTreeMap::new();
        for ((campaign, actor), by) in attributed {
            let through = (direct[&campaign].clone(), by);
            let of_actor = used.entry(actor).or_default();
            of_actor.campaigns.insert(campaign, through);
        }
        for (user, by) in direct {
            used.entry(user).or_default().direct = Some(by);
        }
        Ok(Users {
            used,
            together: intel.named_with(technique),
        })
    }

    /// The sources that name `id` together with the technique and do not say that it uses it.
    fn named_together(&self, id: &str) -> Vec<Named> {
        let together = self.together.get(id).map_or(&[][..], Vec::as_slice);
        only_named(together, self.used.get(id).and_then(|u| u.direct.as_ref()))
    }
}
