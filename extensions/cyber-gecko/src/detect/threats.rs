//! The adversaries and software that a name finds or that use one technique.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use gecko_extension_api::GraphReader;

use super::catalog::{cut_chars, enrich, key_of, matches_q, matches_stix_id, scan};
use super::hops::references;
use super::links::{ATTACK, Linked, Stated, attack_source, only_named, reply_sources, sources_of};
use super::matrix::LiveTechnique;
use super::procedures_read::no_technique;
use super::related::{Family, shown_name};
use super::request::{MAX_NAME_CHARS, MAX_OTHER_NAMES};
use super::{
    CatalogKey, DetectError, Named, RelatedThreatRow, RelatedUse, Relation, RowUse, StixKind,
    StixRow, ThreatObject, ThreatRef, ThreatRow, Threats, ThreatsRequest, ThroughCampaign, field,
    live, live_replacements, read_rows, retired_technique_message,
};
use crate::intel::read::{Access, Intel, RecordRow, StatementDetails, Thing, ThingKind};
use crate::procedures::resolve_techniques;

/// The threats that `req` selects, the closest matches first, as ATT&CK and the sources that
/// `access` allows have them. A group or threat actor uses a technique when it does so itself
/// or a live campaign attributed to it does; what only its software can do is not its own use,
/// and selects the software alone. Those that use only a parent or a sub-technique of it are in
/// a list of their own. Refuses a technique that is unknown or no longer live, which an empty
/// list would hide.
pub async fn threats(
    graph: &dyn GraphReader,
    access: Access,
    req: &ThreatsRequest,
) -> Result<Threats, DetectError> {
    let intel = Intel::read(graph, access).await?;
    threats_with(graph, req, &intel).await
}

/// [`threats`] over an already-loaded [`Intel`] snapshot.
pub async fn threats_with(
    graph: &dyn GraphReader,
    req: &ThreatsRequest,
    intel: &Intel,
) -> Result<Threats, DetectError> {
    let (asked, all_candidates) = tokio::try_join!(
        async {
            match &req.technique {
                None => Ok(None),
                Some(id) => Asked::read(graph, intel, id).await.map(Some),
            }
        },
        candidates(graph, intel, req),
    )?;
    let (mut only_named, mut related_only_named) = (0, 0);
    let mut found: Vec<Found> = Vec::new();
    for candidate in all_candidates {
        let (exact, related) = match &asked {
            None => (Tie::Uses, Tie::None),
            Some(asked) => asked.ties(&candidate.row.concept_id),
        };
        if exact == Tie::None && related == Tie::None {
            continue;
        }
        let Some(found_as) = candidate.found(req) else {
            continue;
        };
        if exact == Tie::Named {
            only_named += 1;
        }
        if exact == Tie::None && related == Tie::Named {
            related_only_named += 1;
        }
        found.push(Found {
            candidate,
            found_as,
            exact,
            related,
        });
    }
    let limit = req.limit.get();
    let listed = |tie: Tie| tie == Tie::Uses || (tie == Tie::Named && req.include_named_together);
    let threats = found.iter().filter(|f| listed(f.exact));
    let (total, threats) = first(threats, |f| f.exact, limit);
    // One that is only named together with both is told once, by the technique asked for.
    let related = found.iter().filter(|f| match f.exact {
        Tie::None => listed(f.related),
        Tie::Named => f.related == Tie::Uses,
        Tie::Uses => false,
    });
    let (related_total, related) = first(related, |f| f.related, limit);

    let asked_uses = |f: &Found| asked.as_ref()?.users.used.get(f.id());
    let related_uses = |f: &&Found| {
        let related = asked.iter().flat_map(|a| &a.related);
        let uses = related.filter_map(|r| r.users.used.get(f.id()));
        uses.collect::<Vec<_>>()
    };
    let uses = threats.iter().filter_map(|f| asked_uses(f));
    let uses: Vec<&Use> = uses.chain(related.iter().flat_map(related_uses)).collect();

    let shown = threats.iter().chain(&related);
    let mut rows: Vec<StixRow> = shown.map(|f| f.candidate.row.clone()).collect();
    let (write, (), attack) = tokio::try_join!(
        Write::read(graph, intel, &uses),
        enrich(graph, &mut rows),
        attack_source(graph),
    )?;
    let related_rows = rows.split_off(threats.len());
    let threats: Vec<ThreatRow> = threats
        .into_iter()
        .zip(rows)
        .map(|(f, row)| ThreatRow {
            object: f.object(row),
            matched_name: f.found_as.shown_name(),
            matched_in: f.found_as.by.clone(),
            used: asked_uses(f).map(|used| write.used(used)),
            named_together: asked
                .as_ref()
                .map_or(vec![], |a| a.users.named_together(f.id())),
        })
        .collect();
    let related: Vec<RelatedThreatRow> = related
        .into_iter()
        .zip(related_rows)
        .map(|(f, row)| RelatedThreatRow {
            object: f.object(row),
            matched_name: f.found_as.shown_name(),
            matched_in: f.found_as.by.clone(),
            via: asked
                .iter()
                .flat_map(|a| &a.related)
                .filter(|r| listed(r.users.tie(f.id())))
                .map(|r| RelatedUse {
                    concept_id: r.technique.concept_id.clone(),
                    attack_id: r.technique.attack_id.clone(),
                    name: shown_name(&r.technique),
                    relation: r.relation,
                    used: r.users.used.get(f.id()).map(|used| write.used(used)),
                    named_together: r.users.named_together(f.id()),
                })
                .collect(),
        })
        .collect();

    let named = sources_in(&threats, &related);
    Ok(Threats {
        total,
        withheld_sources: intel.withheld,
        sources: reply_sources(&named, intel, attack),
        named_together_only: asked.is_some().then_some(only_named),
        threats,
        threats_by_related_technique: related,
        related_total: asked.is_some().then_some(related_total),
        related_named_together_only: asked.is_some().then_some(related_only_named),
    })
}

/// How many threats `found` has, and the first `limit` in the order of a reply: those whose
/// `tie` is only a mention last.
fn first<'f, 'a>(
    found: impl Iterator<Item = &'f Found<'a>>,
    tie: impl Fn(&Found) -> Tie,
    limit: usize,
) -> (u64, Vec<&'f Found<'a>>) {
    let mut found: Vec<&Found> = found.collect();
    found.sort_by(|a, b| {
        (
            tie(a) != Tie::Uses,
            a.found_as.key.rank,
            !a.candidate.in_attack,
            &a.found_as.key,
        )
            .cmp(&(
                tie(b) != Tie::Uses,
                b.found_as.key.rank,
                !b.candidate.in_attack,
                &b.found_as.key,
            ))
    });
    let total = found.len() as u64;
    found.truncate(limit);
    (total, found)
}

/// Every source that the rows of either list name.
fn sources_in(threats: &[ThreatRow], related: &[RelatedThreatRow]) -> BTreeSet<String> {
    let rows = threats.iter().map(|t| (&t.object, &t.matched_in));
    let rows = rows.chain(related.iter().map(|t| (&t.object, &t.matched_in)));
    let mut ids: BTreeSet<String> = rows
        .flat_map(|(object, matched_in)| object.sources.iter().chain(matched_in))
        .cloned()
        .collect();
    let via = related.iter().flat_map(|t| &t.via);
    let ties = threats.iter().map(|t| (&t.used, &t.named_together));
    for (used, named) in ties.chain(via.map(|v| (&v.used, &v.named_together))) {
        ids.extend(named.iter().map(|n| n.source.clone()));
        if let Some(used) = used {
            ids.extend(used.direct.iter().flat_map(sources_of));
            for campaign in &used.campaigns {
                ids.extend(sources_of(&campaign.link));
                ids.extend(sources_of(&campaign.attributed));
            }
        }
    }
    ids
}

/// Writes uses as a reply shows them.
struct Write<'a> {
    intel: &'a Intel,
    said: BTreeMap<String, StatementDetails>,
    /// The campaigns of the uses, by id.
    campaigns: BTreeMap<String, ThreatRef>,
}

impl<'a> Write<'a> {
    /// With what is said of `uses`, and the names of their campaigns.
    async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        uses: &[&Use<'_>],
    ) -> Result<Write<'a>, DetectError> {
        let keys: BTreeSet<&str> = uses.iter().flat_map(|u| u.keys()).collect();
        let campaigns: BTreeSet<&String> = uses.iter().flat_map(|u| u.campaigns.keys()).collect();
        let empty_known = BTreeMap::new();
        let (said, campaigns) = tokio::try_join!(
            intel.said(graph, &keys),
            references(graph, intel, &empty_known, campaigns.into_iter()),
        )?;
        Ok(Write {
            intel,
            said,
            campaigns,
        })
    }

    fn used(&self, used: &Use<'_>) -> RowUse {
        let link = |by: &Linked<'_>| by.link(self.intel, &self.said);
        let campaigns = used.campaigns.iter();
        RowUse {
            direct: used.direct.as_ref().map(link),
            campaigns: campaigns
                .map(|(id, (uses, attributed))| {
                    let campaign = self.campaigns.get(id);
                    ThroughCampaign {
                        id: id.clone(),
                        attack_id: campaign.and_then(|c| c.attack_id.clone()),
                        title: campaign.and_then(|c| c.title.clone()),
                        link: link(uses),
                        attributed: link(attributed),
                    }
                })
                .collect(),
        }
    }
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

impl FoundAs {
    fn shown_name(&self) -> Option<String> {
        let name = self.name.as_deref();
        name.map(|n| cut_chars(n, MAX_NAME_CHARS))
    }
}

struct Found<'a> {
    candidate: Candidate<'a>,
    found_as: FoundAs,
    /// With the technique asked for; [`Tie::Uses`] when none was.
    exact: Tie,
    /// The closest with any technique related to that one.
    related: Tie,
}

impl Found<'_> {
    fn id(&self) -> &str {
        &self.candidate.row.concept_id
    }

    /// What a reply shows of it, of its row once enriched.
    fn object(&self, mut row: StixRow) -> ThreatObject {
        row.description = None;
        ThreatObject::of(row, self.candidate.in_attack, self.candidate.thing)
    }
}

/// How a threat and a technique are tied, the closest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tie {
    None,
    /// A source names the two together, and nobody says that the threat uses it.
    Named,
    Uses,
}

/// Who uses the technique asked for, and who each one related to it.
struct Asked<'a> {
    users: Users<'a>,
    related: Vec<RelatedUsers<'a>>,
}

struct RelatedUsers<'a> {
    relation: Relation,
    technique: LiveTechnique,
    users: Users<'a>,
}

impl<'a> Asked<'a> {
    /// Of the live technique with the ATT&CK id `id`.
    async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        id: &str,
    ) -> Result<Asked<'a>, DetectError> {
        let (technique, family) = tokio::try_join!(live_technique(graph, id), Family::read(graph))?;
        let related = family.related(&technique);
        let ids = related.iter().map(|(_, t)| t.concept_id.as_str());
        let ids: Vec<&str> = [technique.as_str()].into_iter().chain(ids).collect();
        let mut users = Users::read(graph, intel, &ids).await?.into_iter();
        let asked = users.next();
        let related = related.iter().zip(users);
        Ok(Asked {
            users: asked.ok_or_else(|| no_technique(id))?,
            related: related
                .map(|((relation, technique), users)| RelatedUsers {
                    relation: *relation,
                    technique: (*technique).clone(),
                    users,
                })
                .collect(),
        })
    }

    /// How the threat `id` is tied to the technique, and at most to one related to it.
    fn ties(&self, id: &str) -> (Tie, Tie) {
        let related = self.related.iter().map(|r| r.users.tie(id)).max();
        (self.users.tie(id), related.unwrap_or(Tie::None))
    }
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
    /// Those of each of `techniques`, by concept id, in that order.
    async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        techniques: &[&str],
    ) -> Result<Vec<Users<'a>>, DetectError> {
        let mut direct: BTreeMap<String, BTreeMap<String, Linked>> = BTreeMap::new();
        let query = "given $t: string; \
             match uses (user: $u, used: $o); $o has concept-id $oc; $oc == $t; \
             fetch { \"user\": $u.concept-id, \"used\": $oc };";
        let given: Vec<Vec<&str>> = techniques.iter().map(|t| vec![*t]).collect();
        for row in read_rows(graph, query, &["t"], &given).await? {
            let users = direct.entry(field(&row, "used")?).or_default();
            users.entry(field(&row, "user")?).or_default().attack = true;
        }
        let uses = Stated::of(intel, "uses");
        for technique in techniques {
            let users = direct.entry(technique.to_string()).or_default();
            for (user, statement) in uses.to.get(technique).into_iter().flatten() {
                let linked = users.entry(user.id.clone()).or_default();
                linked.stated.push(statement);
            }
        }
        let users: BTreeSet<&str> = direct
            .values()
            .flat_map(|u| u.keys())
            .map(|u| &**u)
            .collect();
        let attributed = attributed(graph, intel, &users).await?;
        let all = techniques.iter().map(|technique| {
            let mut used: BTreeMap<String, Use> = BTreeMap::new();
            for (user, by) in direct.remove(*technique).unwrap_or_default() {
                for (actor, attributed) in attributed.get(&user).into_iter().flatten() {
                    let through = (by.clone(), attributed.clone());
                    let of_actor = used.entry(actor.clone()).or_default();
                    of_actor.campaigns.insert(user.clone(), through);
                }
                used.entry(user).or_default().direct = Some(by);
            }
            Users {
                used,
                together: intel.named_with(technique),
            }
        });
        Ok(all.collect())
    }

    fn tie(&self, id: &str) -> Tie {
        if self.used.contains_key(id) {
            Tie::Uses
        } else if self.together.contains_key(id) {
            Tie::Named
        } else {
            Tie::None
        }
    }

    /// The sources that name `id` together with the technique and do not say that it uses it.
    fn named_together(&self, id: &str) -> Vec<Named> {
        let together = self.together.get(id).map_or(&[][..], Vec::as_slice);
        only_named(together, self.used.get(id).and_then(|u| u.direct.as_ref()))
    }
}

/// Each actor that a campaign of `users` is attributed to, by the campaign's id, then by its own.
async fn attributed<'a>(
    graph: &dyn GraphReader,
    intel: &'a Intel,
    users: &BTreeSet<&str>,
) -> Result<BTreeMap<String, BTreeMap<String, Linked<'a>>>, DetectError> {
    let mut attributed: BTreeMap<String, BTreeMap<String, Linked>> = BTreeMap::new();
    let query = format!(
        "given $u: string; \
         match $c isa campaign, has concept-id $cc; $cc == $u; {} \
               attributed-to (attributee: $c, actor: $a); {} \
         fetch {{ \"user\": $a.concept-id, \"campaign\": $cc }};",
        live("c"),
        live("a"),
    );
    let given: Vec<Vec<&str>> = users.iter().map(|id| vec![*id]).collect();
    for row in read_rows(graph, &query, &["u"], &given).await? {
        let actors = attributed.entry(field(&row, "campaign")?).or_default();
        actors.entry(field(&row, "user")?).or_default().attack = true;
    }
    let attributions = Stated::of(intel, "attributed-to");
    for campaign in users {
        let thing = intel.things.get(*campaign);
        if !thing.is_some_and(|t| t.kind() == ThingKind::Campaign && t.is_live()) {
            continue;
        }
        for (actor, statement) in attributions.from.get(campaign).into_iter().flatten() {
            if actor.kind() == ThingKind::Actor && actor.is_live() {
                let actors = attributed.entry(campaign.to_string()).or_default();
                let linked = actors.entry(actor.id.clone()).or_default();
                linked.stated.push(statement);
            }
        }
    }
    Ok(attributed)
}
