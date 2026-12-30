//! One adversary or piece of software, with what is held here for each of its techniques.
//!
//! The links come from ATT&CK or another source, and every link keeps how it was made: what
//! the threat does itself, what a campaign attributed to it did, and what only its software
//! can do are never merged. The rest is joined from the parts of the other reads: the
//! procedures with their claims and findings ([`StoredProcedures`]), the telemetry evaluation
//! and the matrix's [`roll_up`].

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};
use serde_json::Value;

use super::catalog::{cut_chars, object};
use super::detections::check_status;
use super::matrix::{
    LiveTechnique, claim_order, coverage_notes, live_sub_techniques, live_techniques, roll_up,
    stored_stix_if_any,
};
use super::neighborhood::titles;
use super::overlay::{OverlayTarget, SOFTWARE_USERS, id_attribute, resolve_user};
use super::procedures_read::StoredProcedures;
use super::request::MAX_NAME_CHARS;
use super::telemetry::{PairTelemetry, PlatformStatus, declared_platforms, telemetry};
use super::{
    CellStatus, DetectError, Pair, PlatformCheck, ReferenceBasis, RuleRef, StixCollection,
    StixKind, StixRow, Threat, ThreatBasis, ThreatClaim, ThreatCounts, ThreatProcedure, ThreatRef,
    ThreatRequest, ThreatSoftware, ThreatSource, ThreatTechnique, ThreatUse, UsedBy, field,
    has_detection_strategies, live, opt_str, read, read_rows,
};

/// The longest description a threat shows, in characters.
const MAX_DESCRIPTION_CHARS: usize = 2000;

const NO_STRATEGIES: &str = "the synced ATT&CK has no detection strategies (v18 or later has them), \
     so no sensor can be judged and every claimed technique is unassessed";
const NOT_ITS_PROCEDURES: &str = "a procedure is listed because it is tied to a technique this \
     threat uses, not because the threat uses the procedure";
const NOT_IN_THE_OVERLAY: &str =
    "techniques of attributed campaigns are included here and not in the matrix overlay";
const NOT_HOW: &str = "this does not say how the threat performed a technique";

/// The threat that `req` names, with the claims and findings holding at `point` that `actor`
/// may see. Refuses an id of something that uses no techniques or is no longer live.
pub async fn threat(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &ThreatRequest,
) -> Result<Threat, DetectError> {
    let target = target(graph, &req.id).await?;
    let shown = shown(graph, &target).await?;
    let mut links = Links::read(graph, &target).await?;

    let mut parents: BTreeMap<String, String> =
        live_sub_techniques(graph).await?.into_iter().collect();
    let mut techniques: Vec<(LiveTechnique, ThreatUse)> = live_techniques(graph)
        .await?
        .into_iter()
        .filter_map(|t| {
            let used = links.used.remove(&t.concept_id)?;
            Some((t, used))
        })
        .collect();
    let order = |(t, used): &(LiveTechnique, ThreatUse)| {
        let id = t.attack_id.clone();
        (Closest::of(used), id.is_none(), id, t.concept_id.clone())
    };
    techniques.sort_by_cached_key(order);

    let declared = declared_platforms(graph).await?;
    let strategies = has_detection_strategies(graph).await?;
    let stored = StoredProcedures::read(graph, actor, point).await?;
    let mut claims = claims_by_technique(&stored);
    let pairs: BTreeSet<Pair> = techniques
        .iter()
        .flat_map(|(t, _)| declared.iter().map(|p| (t.concept_id.clone(), p.clone())))
        .collect();
    let judged = telemetry(graph, &pairs, &declared).await?;

    let mut counts = ThreatCounts::default();
    let mut listed = Vec::new();
    for (technique, used) in techniques {
        let closest = Closest::of(&used);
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
        match closest {
            Closest::Direct => counts.direct.add(status),
            Closest::Campaign => counts.campaigns.add(status),
            Closest::Software => counts.software.add(status),
        }
        if closest == Closest::Software && !req.include_software_techniques {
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
            used,
            status,
            claims,
        });
    }

    let rules = rules(graph, &listed).await?;
    let procedures = procedures(&stored, &listed);
    let source = source(graph, &target.concept_id).await?;

    let mut notes = coverage_notes(None, &declared, None);
    if !strategies {
        notes.push(NO_STRATEGIES.into());
    }
    let left_out = counts.software.live;
    if left_out > 0 && !req.include_software_techniques {
        let (s, are) = if left_out == 1 {
            ("", "is")
        } else {
            ("s", "are")
        };
        notes.push(format!(
            "{left_out} technique{s} known only through software {are} not listed; \
             include_software_techniques lists them"
        ));
    }
    if !procedures.is_empty() {
        notes.push(NOT_ITS_PROCEDURES.into());
    }
    if !links.campaigns.is_empty() {
        notes.push(NOT_IN_THE_OVERLAY.into());
    }
    // Ids, not titles: a title is text from a file, and a note is this reply's own words.
    let ids = |of: &[ThreatRef]| of.iter().map(label).collect::<Vec<_>>().join(", ");
    let (to, from) = (ids(&links.attributed_to), ids(&links.attributed_from));
    if target.stix_type == StixKind::Campaign.as_str() {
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
    notes.push(NOT_HOW.into());

    Ok(Threat {
        basis: ThreatBasis {
            claims: point.basis(),
            findings: point.basis(),
            documents: ReferenceBasis::Current,
            attack: ReferenceBasis::Current,
            sensors: ReferenceBasis::Current,
        },
        threat: shown,
        source,
        campaigns: links.campaigns,
        attributed_to: links.attributed_to,
        software: links.software,
        techniques: listed,
        rules,
        procedures,
        counts,
        notes,
    })
}

/// The live adversary or software with the concept id, STIX id or ATT&CK id `id`.
async fn target(graph: &dyn GraphReader, id: &str) -> Result<OverlayTarget, DetectError> {
    let attr = if id.contains('/') {
        "concept-id"
    } else {
        id_attribute(id)
    };
    resolve_user(graph, "id", attr, id)
        .await
        .map_err(|e| match e {
            DetectError::NotFound { id, message, .. } => DetectError::NotFound {
                resource: "threat".into(),
                id,
                message: format!("{message}; cyber_threats finds an id by name"),
            },
            other => other,
        })
}

/// `target`'s row of the catalog, with a bounded title and description.
async fn shown(graph: &dyn GraphReader, target: &OverlayTarget) -> Result<StixRow, DetectError> {
    let kind = StixKind::parse(&target.stix_type).ok_or_else(|| {
        DetectError::Malformed(format!("no kind of threat is a `{}`", target.stix_type))
    })?;
    let mut row = object(graph, kind, &target.concept_id).await?;
    row.title = row.title.map(|t| cut_chars(&t, MAX_NAME_CHARS));
    row.description = row
        .description
        .map(|d| cut_chars(&d, MAX_DESCRIPTION_CHARS));
    Ok(row)
}

/// The closest link of a threat to a technique, the closest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Closest {
    Direct,
    Campaign,
    Software,
}

impl Closest {
    fn of(used: &ThreatUse) -> Closest {
        if used.direct {
            Closest::Direct
        } else if !used.campaigns.is_empty() {
            Closest::Campaign
        } else {
            Closest::Software
        }
    }
}

/// What the sources link to a threat, only the live objects.
#[derive(Default)]
struct Links {
    /// Attributed to it.
    campaigns: Vec<ThreatRef>,
    /// The groups and actors it is attributed to.
    attributed_to: Vec<ThreatRef>,
    /// The groups attributed to it.
    attributed_from: Vec<ThreatRef>,
    software: Vec<ThreatSoftware>,
    /// How each technique is linked, by concept id.
    used: BTreeMap<String, ThreatUse>,
}

impl Links {
    async fn read(graph: &dyn GraphReader, target: &OverlayTarget) -> Result<Links, DetectError> {
        let mut links = Links::default();
        for (from, other) in attributed(graph, "attributee", "actor", &target.concept_id).await? {
            if from == StixKind::Campaign.as_str() {
                links.campaigns.push(other);
            } else {
                links.attributed_from.push(other);
            }
        }
        let to = attributed(graph, "actor", "attributee", &target.concept_id).await?;
        links.attributed_to = to.into_iter().map(|(_, other)| other).collect();

        // The adversaries whose acts count: the threat, then its campaigns by their label.
        let mut users: BTreeMap<&str, Option<&str>> =
            BTreeMap::from([(target.concept_id.as_str(), None)]);
        for campaign in &links.campaigns {
            users.insert(&campaign.concept_id, Some(label(campaign)));
        }

        let mut software: BTreeMap<String, ThreatSoftware> = BTreeMap::new();
        if SOFTWARE_USERS.contains(&target.stix_type.as_str()) {
            let is_software = "{ $x isa malware; } or { $x isa tool; };";
            for row in used_by(graph, users.keys().copied(), is_software).await? {
                let found = threat_ref(&row)?;
                let entry =
                    software
                        .entry(found.concept_id.clone())
                        .or_insert_with(|| ThreatSoftware {
                            software: found,
                            used_by: UsedBy::default(),
                        });
                match users.get(field(&row, "user")?.as_str()) {
                    Some(Some(campaign)) => entry.used_by.campaigns.push(campaign.to_string()),
                    _ => entry.used_by.direct = true,
                }
            }
        }

        let reaching = users.keys().copied();
        let reaching = reaching.chain(software.keys().map(String::as_str));
        for row in used_by(graph, reaching, "$x isa attack-pattern;").await? {
            let user = field(&row, "user")?;
            let used = links.used.entry(field(&row, "concept_id")?).or_default();
            match (users.get(user.as_str()), software.get(&user)) {
                (Some(None), _) => used.direct = true,
                (Some(Some(campaign)), _) => used.campaigns.push(campaign.to_string()),
                (None, Some(tool)) => used.software.push(label(&tool.software).to_string()),
                (None, None) => {
                    return Err(DetectError::Malformed(format!(
                        "a link of a user that was not asked for: {row}"
                    )));
                }
            }
        }

        for used in links.used.values_mut() {
            used.campaigns.sort();
            used.campaigns.dedup();
            used.software.sort();
            used.software.dedup();
        }
        links.software = software.into_values().collect();
        for tool in &mut links.software {
            tool.used_by.campaigns.sort();
            tool.used_by.campaigns.dedup();
        }
        links
            .software
            .sort_by(|a, b| by_id(&a.software, &b.software));
        Ok(links)
    }
}

/// The live objects that play `role` where `id` plays `of` in an attribution, each with its
/// STIX type. The roles are fixed labels, never input.
async fn attributed(
    graph: &dyn GraphReader,
    role: &str,
    of: &str,
    id: &str,
) -> Result<Vec<(String, ThreatRef)>, DetectError> {
    let query = format!(
        "given $id: string; \
         match $o has concept-id $oc; $oc == $id; attributed-to ({of}: $o, {role}: $x); \
               $x isa cyber-object, has concept-type $type; {} \
         fetch {{ \"type\": $type, \"concept_id\": $x.concept-id, \
                 \"attack_id\": $x.attack-id, \"title\": $x.title }};",
        live("x")
    );
    let mut found = read(graph, &query, &["id"], &[id])
        .await?
        .iter()
        .map(|row| Ok((field(row, "type")?, threat_ref(row)?)))
        .collect::<Result<Vec<_>, DetectError>>()?;
    found.sort_by(|a, b| by_id(&a.1, &b.1));
    found.dedup();
    Ok(found)
}

/// The live objects `$x` that match `is`, a fixed pattern, and that one of `users` uses, each
/// with its user.
async fn used_by<'a>(
    graph: &dyn GraphReader,
    users: impl Iterator<Item = &'a str>,
    is: &str,
) -> Result<Vec<Value>, DetectError> {
    let query = format!(
        "given $user: string; \
         match $u has concept-id $uc; $uc == $user; uses (user: $u, used: $x); {is} {} \
         fetch {{ \"user\": $uc, \"concept_id\": $x.concept-id, \
                 \"attack_id\": $x.attack-id, \"title\": $x.title }};",
        live("x")
    );
    let users: Vec<Vec<&str>> = users.map(|u| vec![u]).collect();
    read_rows(graph, &query, &["user"], &users).await
}

fn threat_ref(row: &Value) -> Result<ThreatRef, DetectError> {
    Ok(ThreatRef {
        concept_id: field(row, "concept_id")?,
        attack_id: opt_str(row, "attack_id"),
        title: opt_str(row, "title").map(|t| cut_chars(&t, MAX_NAME_CHARS)),
    })
}

/// How a list of ids names `of`: its ATT&CK id, or its concept id without one.
fn label(of: &ThreatRef) -> &str {
    of.attack_id.as_deref().unwrap_or(&of.concept_id)
}

/// By ATT&CK id, then those without one by concept id.
fn by_id(a: &ThreatRef, b: &ThreatRef) -> std::cmp::Ordering {
    let key = |r: &ThreatRef| {
        (
            r.attack_id.is_none(),
            r.attack_id.clone(),
            r.concept_id.clone(),
        )
    };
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

/// The bundles that contain the concept `id`, and the STIX collection they hold.
async fn source(graph: &dyn GraphReader, id: &str) -> Result<ThreatSource, DetectError> {
    let bundles = read(
        graph,
        "given $id: string; \
         match $m isa concept, has concept-id $c; $c == $id; \
               containment (container: $b, member: $m); $b isa bundle, has bundle-name $n; \
         fetch { \"bundle\": $n };",
        &["id"],
        &[id],
    )
    .await?
    .iter()
    .map(|row| field(row, "bundle"))
    .collect::<Result<BTreeSet<String>, _>>()?;

    let query = format!(
        "match $m isa cyber-object, has concept-type \"x-mitre-collection\", has concept-id $c; {} \
               containment (container: $b, member: $m); $b isa bundle, has bundle-name $n; \
         fetch {{ \"concept_id\": $c, \"bundle\": $n, \"metadata\": $m.metadata-json }};",
        live("m")
    );
    let mut collections: BTreeMap<String, StixCollection> = BTreeMap::new();
    for row in read(graph, &query, &[], &[]).await? {
        if !bundles.contains(&field(&row, "bundle")?) {
            continue;
        }
        let stix = stored_stix_if_any(&row)?.unwrap_or_default();
        let text = |name: &str| stix.get(name).and_then(Value::as_str).map(str::to_string);
        // One without a name says nothing about where the threat comes from.
        if let Some(name) = text("name") {
            let version = text("x_mitre_version");
            collections.insert(field(&row, "concept_id")?, StixCollection { name, version });
        }
    }
    let collection = match collections.len() {
        1 => collections.into_values().next(),
        _ => None,
    };
    Ok(ThreatSource {
        bundles: bundles.into_iter().collect(),
        collection,
    })
}

#[cfg(test)]
mod tests {
    use super::super::testing::ScriptedReader;
    use super::*;
    use serde_json::json;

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
            vec![json!({ "bundle": "attack" })],
            vec![], // collections
        ]
    }

    async fn run(graph: &ScriptedReader) -> Threat {
        let req = ThreatRequest::new("G1".into(), false).expect("request");
        let now = chrono::Utc::now();
        let point = BitemporalPoint::Present { now };
        let reply = threat(graph, &ActorId::new("ann"), &point, &req).await;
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
