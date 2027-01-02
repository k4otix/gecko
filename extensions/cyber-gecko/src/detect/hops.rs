//! What is linked to one threat, and who says each link: the campaigns attributed to it, the
//! software that it or they use, and the techniques that any of those use.
//!
//! Each hop is merged from ATT&CK and the sources before the next is read, so ATT&CK's links
//! are followed from what a source brought in too. What a campaign did is the threat's; what
//! another actor did is not.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::catalog::cut_chars;
use super::links::{ATTACK, Linked, Stated};
use super::request::MAX_NAME_CHARS;
use super::{DetectError, StixKind, ThreatRef, field, live, opt_str, read, read_rows};
use crate::intel::read::{Intel, StatementRow, Thing, ThingKind};

/// The closest link of a threat to a technique, the closest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Closest {
    Direct,
    Campaign,
    Software,
    /// No use: a source only names the two together.
    NamedTogether,
}

/// Who says that something is used: by the threat, by its campaigns and by their software, the
/// last two by id.
#[derive(Default)]
pub(super) struct Uses<'a> {
    pub direct: Option<Linked<'a>>,
    pub campaigns: BTreeMap<String, Linked<'a>>,
    pub software: BTreeMap<String, Linked<'a>>,
}

impl<'a> Uses<'a> {
    /// The link of `user`, which is `hop` away from the threat.
    fn by(&mut self, user: &str, hop: Closest) -> &mut Linked<'a> {
        match hop {
            Closest::Campaign => self.campaigns.entry(user.to_string()).or_default(),
            Closest::Software => self.software.entry(user.to_string()).or_default(),
            Closest::Direct | Closest::NamedTogether => self.direct.get_or_insert_default(),
        }
    }

    /// The keys of the statements that a reply shows.
    pub fn keys(&self) -> impl Iterator<Item = &'a str> {
        let through = self.campaigns.values().chain(self.software.values());
        self.direct.iter().chain(through).flat_map(Linked::keys)
    }
}

/// What is linked to a threat, by id. Only techniques may be retired.
#[derive(Default)]
pub(super) struct Hops<'a> {
    /// The campaigns attributed to it.
    pub campaigns: BTreeMap<String, Linked<'a>>,
    /// The groups and actors it is attributed to.
    pub attributed_to: BTreeMap<String, Linked<'a>>,
    /// The groups and actors attributed to it.
    pub attributed_from: BTreeMap<String, Linked<'a>>,
    pub software: BTreeMap<String, Uses<'a>>,
    pub techniques: BTreeMap<String, Uses<'a>>,
    /// The objects that ATT&CK's own links gave.
    pub known: BTreeMap<String, ThreatRef>,
}

impl<'a> Hops<'a> {
    /// All that is linked to the threat `id`, which is of `kind`.
    pub async fn read(
        graph: &dyn GraphReader,
        intel: &'a Intel,
        id: &str,
        kind: ThingKind,
    ) -> Result<Hops<'a>, DetectError> {
        let mut hops = Hops::default();
        hops.attributions(graph, intel, id).await?;

        let mut users = BTreeMap::from([(id.to_string(), Closest::Direct)]);
        let campaigns = hops.campaigns.keys().cloned();
        users.extend(campaigns.map(|campaign| (campaign, Closest::Campaign)));
        let uses = Stated::of(intel, "uses");
        if kind != ThingKind::Software {
            let is = "{ $x isa malware; } or { $x isa tool; };";
            let used = hops.used(graph, &uses, &users, is, ThingKind::Software);
            hops.software = used.await?;
        }
        let software = hops.software.keys().cloned();
        users.extend(software.map(|software| (software, Closest::Software)));
        let is = "$x isa attack-pattern;";
        let used = hops.used(graph, &uses, &users, is, ThingKind::Technique);
        hops.techniques = used.await?;
        Ok(hops)
    }

    async fn attributions(
        &mut self,
        graph: &dyn GraphReader,
        intel: &'a Intel,
        id: &str,
    ) -> Result<(), DetectError> {
        let (from_rows, to_rows) = tokio::try_join!(
            attributed(graph, "attributee", "actor", id),
            attributed(graph, "actor", "attributee", id),
        )?;
        for (is_campaign, other) in from_rows {
            let from = match is_campaign {
                true => &mut self.campaigns,
                false => &mut self.attributed_from,
            };
            from.entry(other.id.clone()).or_default().attack = true;
            self.known.insert(other.id.clone(), other);
        }
        for (_, other) in to_rows {
            let to = self.attributed_to.entry(other.id.clone()).or_default();
            to.attack = true;
            self.known.insert(other.id.clone(), other);
        }

        let stated = Stated::of(intel, "attributed-to");
        let others = |ends: Option<&Vec<(&'a Thing, &'a StatementRow)>>| {
            let ends = ends.into_iter().flatten().copied();
            let ends = ends.filter(|(other, _)| other.id != id && other.is_live());
            ends.collect::<Vec<_>>()
        };
        for (other, statement) in others(stated.to.get(id)) {
            let from = match other.kind() {
                ThingKind::Campaign => &mut self.campaigns,
                ThingKind::Actor => &mut self.attributed_from,
                _ => continue,
            };
            let linked = from.entry(other.id.clone()).or_default();
            linked.stated.push(statement);
        }
        for (other, statement) in others(stated.from.get(id)) {
            if other.kind() == ThingKind::Actor {
                let linked = self.attributed_to.entry(other.id.clone()).or_default();
                linked.stated.push(statement);
            }
        }
        Ok(())
    }

    /// What `users`, each so far from the threat, use of `kind`, which `is` says in a query.
    async fn used(
        &mut self,
        graph: &dyn GraphReader,
        stated: &Stated<'a>,
        users: &BTreeMap<String, Closest>,
        is: &str,
        kind: ThingKind,
    ) -> Result<BTreeMap<String, Uses<'a>>, DetectError> {
        let mut used: BTreeMap<String, Uses> = BTreeMap::new();
        for row in used_by(graph, users.keys(), is).await? {
            let (user, found) = (field(&row, "user")?, threat_ref(&row)?);
            let hop = users.get(&user).ok_or_else(|| {
                DetectError::Malformed(format!("a link of a user that was not asked for: {row}"))
            })?;
            let uses = used.entry(found.id.clone()).or_default();
            uses.by(&user, *hop).attack = true;
            self.known.insert(found.id.clone(), found);
        }
        for (user, hop) in users {
            for (thing, statement) in stated.from.get(user.as_str()).into_iter().flatten() {
                let followed = thing.is_live() || kind == ThingKind::Technique;
                if thing.kind() == kind && followed {
                    let uses = used.entry(thing.id.clone()).or_default();
                    uses.by(user, *hop).stated.push(statement);
                }
            }
        }
        Ok(used)
    }

    /// Every statement that one of these links rests on.
    pub fn statements(&self) -> impl Iterator<Item = &'a StatementRow> {
        let ends = [&self.campaigns, &self.attributed_to, &self.attributed_from];
        let uses = self.software.values().chain(self.techniques.values());
        let used = uses.flat_map(|u| {
            let through = u.campaigns.values().chain(u.software.values());
            u.direct.iter().chain(through)
        });
        let links = ends.into_iter().flat_map(BTreeMap::values).chain(used);
        links.flat_map(|linked| linked.stated.iter().copied())
    }

    /// Every way from the threat to a technique that `used` holds, with the sources that say
    /// each link of it.
    pub fn ways<'s>(&'s self, used: &'s Uses<'a>) -> Vec<(Closest, BTreeSet<&'s str>)> {
        let mut ways = Vec::new();
        if let Some(direct) = &used.direct {
            ways.push((Closest::Direct, common(&[direct])));
        }
        for (id, uses) in &used.campaigns {
            ways.push((Closest::Campaign, common(&[uses, &self.campaigns[id]])));
        }
        for (id, can) in &used.software {
            let software = &self.software[id];
            if let Some(direct) = &software.direct {
                ways.push((Closest::Software, common(&[can, direct])));
            }
            for (campaign, uses) in &software.campaigns {
                let links = [can, uses, &self.campaigns[campaign]];
                ways.push((Closest::Software, common(&links)));
            }
        }
        ways
    }
}

/// How a reply names `ids`: ATT&CK's objects in ATT&CK's words, and any other in a source's.
/// Those of ATT&CK's that are not `known` yet are read, all in one query.
pub(super) async fn references(
    graph: &dyn GraphReader,
    intel: &Intel,
    known: &BTreeMap<String, ThreatRef>,
    ids: impl Iterator<Item = &String>,
) -> Result<BTreeMap<String, ThreatRef>, DetectError> {
    let mut found = BTreeMap::new();
    let mut unread: Vec<Vec<&str>> = Vec::new();
    for id in ids {
        let thing = intel.things.get(id);
        if let Some(known) = known.get(id) {
            found.insert(id.clone(), known.clone());
        } else if let Some(thing) = thing.filter(|t| t.concept_id.is_none()) {
            let title = thing.title().map(|t| cut_chars(t, MAX_NAME_CHARS));
            let theirs = ThreatRef {
                id: id.clone(),
                concept_id: None,
                attack_id: thing.attack_id().map(String::from),
                title,
            };
            found.insert(id.clone(), theirs);
        } else {
            unread.push(vec![id]);
        }
    }
    if !unread.is_empty() {
        let query = "given $id: string; \
             match $x isa cyber-object, has concept-id $c; $c == $id; \
             fetch { \"concept_id\": $c, \"attack_id\": $x.attack-id, \
                     \"retired_attack_id\": $x.retired-attack-id, \"title\": $x.title };";
        for row in read_rows(graph, query, &["id"], &unread).await? {
            let mut read = threat_ref(&row)?;
            let retired = || opt_str(&row, "retired_attack_id");
            read.attack_id = read.attack_id.or_else(retired);
            found.insert(read.id.clone(), read);
        }
    }
    Ok(found)
}

/// The sources that say every one of `links`.
fn common<'s>(links: &[&'s Linked<'_>]) -> BTreeSet<&'s str> {
    let sources = |link: &'s Linked<'_>| -> BTreeSet<&'s str> {
        let stated = link.stated.iter().map(|s| s.source.as_str());
        link.attack
            .then_some(ATTACK)
            .into_iter()
            .chain(stated)
            .collect()
    };
    let all = links.iter().map(|link| sources(link));
    all.reduce(|a, b| &a & &b).unwrap_or_default()
}

/// The live objects that play `role` where `id` plays `of` in an attribution by ATT&CK, and
/// whether each is a campaign. The roles are fixed labels, never input.
async fn attributed(
    graph: &dyn GraphReader,
    role: &str,
    of: &str,
    id: &str,
) -> Result<Vec<(bool, ThreatRef)>, DetectError> {
    let query = format!(
        "given $id: string; \
         match $o has concept-id $oc; $oc == $id; attributed-to ({of}: $o, {role}: $x); \
               $x isa cyber-object, has concept-type $type; {} \
         fetch {{ \"type\": $type, \"concept_id\": $x.concept-id, \
                 \"attack_id\": $x.attack-id, \"title\": $x.title }};",
        live("x")
    );
    let rows = read(graph, &query, &["id"], &[id]).await?;
    rows.iter()
        .map(|row| {
            let is_campaign = field(row, "type")? == StixKind::Campaign.as_str();
            Ok((is_campaign, threat_ref(row)?))
        })
        .collect()
}

/// The live objects `$x` that match `is`, a fixed pattern, and that ATT&CK says one of `users`
/// uses, each with its user.
async fn used_by(
    graph: &dyn GraphReader,
    users: impl Iterator<Item = &String>,
    is: &str,
) -> Result<Vec<Value>, DetectError> {
    let query = format!(
        "given $user: string; \
         match $u has concept-id $uc; $uc == $user; uses (user: $u, used: $x); {is} {} \
         fetch {{ \"user\": $uc, \"concept_id\": $x.concept-id, \
                 \"attack_id\": $x.attack-id, \"title\": $x.title }};",
        live("x")
    );
    let users: Vec<Vec<&str>> = users.map(|u| vec![u.as_str()]).collect();
    read_rows(graph, &query, &["user"], &users).await
}

fn threat_ref(row: &Value) -> Result<ThreatRef, DetectError> {
    let concept_id = field(row, "concept_id")?;
    Ok(ThreatRef {
        id: concept_id.clone(),
        concept_id: Some(concept_id),
        attack_id: opt_str(row, "attack_id"),
        title: opt_str(row, "title").map(|t| cut_chars(&t, MAX_NAME_CHARS)),
    })
}
