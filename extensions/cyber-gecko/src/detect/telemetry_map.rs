//! The telemetry map: the live techniques a start reaches on one platform, with the
//! rules that claim them and the log sources and sensors their analytics need.
//!
//! It judges with the matrix's and `blinded`'s own parts: the claims that hold
//! ([`point_claims`]), the telemetry evaluation and [`roll_up`]. Everything is counted
//! from claims and verdicts the actor may see, so a hidden one changes no part of it.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{ActorId, BitemporalPoint, DateTime, GraphReader};

use super::claims::point_claims;
use super::detections::{basis, platform_telemetry, window_verdicts};
use super::matrix::{
    LiveTechnique, by_technique, check_platform, coverage_notes, live_sub_techniques,
    live_techniques, roll_up,
};
use super::neighborhood::{concept_type, titles};
use super::overlay::{OverlayTarget, USER_TYPES, lookup_query, not_live, overlay_matches};
use super::telemetry::{PlatformStatus, declared_platforms, telemetry_with_titles};
use super::{
    CellStatus, ClaimCell, DetectError, MapPlatform, MapRule, MapStart, MapTechnique, OverlayMatch,
    Pair, PrecisionWindow, ReachCounts, RetiredClaim, TelemetryMap, TelemetryMapRequest,
    has_detection_strategies, opt_str, read, rule_precision,
};

/// The note when no live technique is stored.
const NO_ATTACK: &str = "no ATT&CK techniques are synced; sync a STIX bundle to fill the map";
/// The exact type of a document.
const DOCUMENT: &str = "concept";
/// The exact type of a technique or sub-technique.
const TECHNIQUE: &str = "attack-pattern";

/// The techniques reached, by concept id, each with how the start uses it when the
/// start is an adversary or software.
type Reached = BTreeMap<String, Option<OverlayMatch>>;

/// The map `req` asks for at `point`, from the claims and verdicts `actor` may see.
/// A database without the cyber schema fails on the first read, before the start is
/// looked up.
pub async fn telemetry_map(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &TelemetryMapRequest,
) -> Result<TelemetryMap, DetectError> {
    let cut = PrecisionWindow::DEFAULT.cutoff(point.valid_at())?;
    let stored = live_techniques(graph).await?;
    let declared = declared_platforms(graph).await?;
    let listed: BTreeSet<String> = stored.iter().flat_map(|t| t.platforms.clone()).collect();
    if let Some(p) = req.platform() {
        check_platform(p, &declared, &listed)?;
    }
    let start = match req.start() {
        Some(id) => Some(read_start(graph, id).await?),
        None => None,
    };
    let sub_techniques = live_sub_techniques(graph).await?;
    let (claims, retired_claims) = by_technique(point_claims(graph, actor, point).await?);
    let detection_strategies = has_detection_strategies(graph).await?;
    let reached = reach(graph, start.as_ref(), &claims, &sub_techniques).await?;

    let attack_techniques = !stored.is_empty();
    let techniques: Vec<(LiveTechnique, Option<OverlayMatch>)> = stored
        .into_iter()
        .filter_map(|t| {
            let overlay = *reached.get(&t.concept_id)?;
            Some((t, overlay))
        })
        .collect();
    let platforms: Vec<MapPlatform> = declared
        .union(&listed)
        .map(|p| {
            let there = techniques.iter().filter(|(t, _)| t.platforms.contains(p));
            let ReachCounts { direct, any } = count(there);
            MapPlatform {
                platform: p.clone(),
                declared: declared.contains(p),
                direct,
                any,
            }
        })
        .collect();
    let platform = req
        .platform()
        .or_else(|| default_platform(&platforms))
        .map(String::from);
    let counts = count(techniques.iter());

    let techniques = match &platform {
        Some(p) => {
            let mut there = techniques;
            there.retain(|(t, _)| t.platforms.contains(p));
            techniques_on(graph, p, &declared, there, claims, sub_techniques).await?
        }
        None => Vec::new(),
    };
    let retired_claims: Vec<RetiredClaim> = retired_claims
        .into_iter()
        .filter(|c| match &start {
            None => true,
            Some(Start::Document(d)) => c.logic_id == d.concept_id,
            Some(_) => false,
        })
        .collect();

    let rules: BTreeSet<String> = techniques
        .iter()
        .flat_map(|t| t.claims.iter().map(|c| c.logic_id.clone()))
        .chain(retired_claims.iter().map(|c| c.logic_id.clone()))
        .collect();
    let rules = map_rules(graph, actor, point, cut, rules).await?;

    Ok(TelemetryMap {
        basis: basis(point),
        attack_techniques,
        detection_strategies,
        start: start.map(Start::into_shown),
        reached: counts,
        platforms,
        notes: coverage_notes(
            (!attack_techniques).then_some(NO_ATTACK),
            &declared,
            platform.as_deref(),
        ),
        platform,
        techniques,
        rules,
        retired_claims,
    })
}

/// The techniques `reached`, all of which list `platform`, judged on it, by concept id.
async fn techniques_on(
    graph: &dyn GraphReader,
    platform: &str,
    declared: &BTreeSet<String>,
    mut reached: Vec<(LiveTechnique, Option<OverlayMatch>)>,
    mut claims: BTreeMap<String, Vec<ClaimCell>>,
    sub_techniques: Vec<(String, String)>,
) -> Result<Vec<MapTechnique>, DetectError> {
    let pair = |t: &LiveTechnique| -> Pair { (t.concept_id.clone(), platform.to_string()) };
    let pairs: BTreeSet<Pair> = reached.iter().map(|(t, _)| pair(t)).collect();
    let (evaluated, sensors) = telemetry_with_titles(graph, &pairs, declared).await?;
    let mut parents: BTreeMap<String, String> = sub_techniques.into_iter().collect();
    reached.sort_by(|(a, _), (b, _)| a.concept_id.cmp(&b.concept_id));
    Ok(reached
        .into_iter()
        .map(|(t, overlay)| {
            let evaluated = evaluated.get(&pair(&t));
            let judged = evaluated.map_or(PlatformStatus::Unassessed, |e| e.status);
            let claims = claims.remove(&t.concept_id).unwrap_or_default();
            MapTechnique {
                parent: parents.remove(&t.concept_id),
                status: if claims.is_empty() {
                    CellStatus::Undetected
                } else {
                    roll_up([judged])
                },
                overlay,
                claims,
                telemetry: platform_telemetry(platform, evaluated, &sensors),
                concept_id: t.concept_id,
                attack_id: t.attack_id,
                name: t.name,
            }
        })
        .collect())
}

/// The rules `ids`, each with its precision over the verdicts from `cut` to the point.
async fn map_rules(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    cut: DateTime,
    ids: BTreeSet<String>,
) -> Result<Vec<MapRule>, DetectError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let verdicts = window_verdicts(graph, actor, point, cut).await?;
    let titles = titles(graph, ids.iter()).await?;
    ids.into_iter()
        .map(|id| {
            let concept = titles.get(&id).ok_or_else(|| {
                DetectError::Malformed(format!("the rule '{id}' has no concept row"))
            })?;
            let verdicts = verdicts.get(&id).into_iter().flat_map(|v| v.values());
            Ok(MapRule {
                title: concept.title.clone(),
                retired_at: concept.retired_at,
                precision: rule_precision(verdicts.copied()),
                concept_id: id,
            })
        })
        .collect()
}

/// What a map starts from, by how it reaches techniques.
enum Start {
    /// An adversary or software: the techniques it uses.
    User(MapStart, OverlayTarget),
    /// A technique: itself and its sub-techniques.
    Technique(MapStart),
    /// A document: the techniques it claims.
    Document(MapStart),
}

impl Start {
    fn into_shown(self) -> MapStart {
        match self {
            Start::User(shown, _) | Start::Technique(shown) | Start::Document(shown) => shown,
        }
    }
}

/// The start with the concept id `id`, refused when it is an ATT&CK object that is not
/// live, or a concept that no map starts from.
async fn read_start(graph: &dyn GraphReader, id: &str) -> Result<Start, DetectError> {
    let entity_type = concept_type(graph, id).await?;
    let shown = |title, attack_id| MapStart {
        concept_id: id.to_string(),
        entity_type: entity_type.clone(),
        title,
        attack_id,
    };
    if entity_type == DOCUMENT {
        let ids = [id.to_string()];
        let title = titles(graph, ids.iter()).await?.remove(id);
        return Ok(Start::Document(shown(title.and_then(|t| t.title), None)));
    }
    let rows = read(graph, &lookup_query("concept-id"), &["id"], &[id]).await?;
    if let Some(row) = rows.first() {
        if let Some(refusal) = not_live("start", id, row) {
            return Err(refusal);
        }
        let shown = shown(opt_str(row, "name"), opt_str(row, "attack_id"));
        if entity_type == TECHNIQUE {
            return Ok(Start::Technique(shown));
        }
        if USER_TYPES.contains(&entity_type.as_str()) {
            let target = OverlayTarget {
                concept_id: id.to_string(),
                stix_id: opt_str(row, "stix_id"),
                attack_id: shown.attack_id.clone(),
                name: shown.title.clone(),
                stix_type: entity_type.clone(),
            };
            return Ok(Start::User(shown, target));
        }
    }
    Err(DetectError::invalid(
        "start",
        format!(
            "start '{id}' is a {entity_type}; a map starts from a document, an {TECHNIQUE} or \
             one of {}",
            USER_TYPES.join(", ")
        ),
    ))
}

/// The techniques `start` reaches: without one, every technique in `claims`.
async fn reach(
    graph: &dyn GraphReader,
    start: Option<&Start>,
    claims: &BTreeMap<String, Vec<ClaimCell>>,
    sub_techniques: &[(String, String)],
) -> Result<Reached, DetectError> {
    Ok(match start {
        None => claims.keys().map(|t| (t.clone(), None)).collect(),
        Some(Start::User(_, target)) => overlay_matches(graph, target)
            .await?
            .into_iter()
            .map(|(t, m)| (t, Some(m)))
            .collect(),
        Some(Start::Technique(shown)) => sub_techniques
            .iter()
            .filter(|(_, parent)| *parent == shown.concept_id)
            .map(|(sub, _)| sub)
            .chain([&shown.concept_id])
            .map(|t| (t.clone(), None))
            .collect(),
        Some(Start::Document(shown)) => claims
            .iter()
            .filter(|(_, claims)| claims.iter().any(|c| c.logic_id == shown.concept_id))
            .map(|(t, _)| (t.clone(), None))
            .collect(),
    })
}

/// `techniques` counted: `direct` leaves out those reached only through software.
fn count<'a>(
    techniques: impl Iterator<Item = &'a (LiveTechnique, Option<OverlayMatch>)>,
) -> ReachCounts {
    let mut counts = ReachCounts::default();
    for (_, overlay) in techniques {
        counts.any += 1;
        counts.direct += u64::from(overlay.is_none_or(|m| m.direct));
    }
    counts
}

/// The platform read when none is asked for: the first by name that is declared and has
/// a direct technique, then that has a direct technique, then that is declared and has
/// any, then that has any.
fn default_platform(platforms: &[MapPlatform]) -> Option<&str> {
    platforms
        .iter()
        .filter(|p| p.any > 0)
        .min_by_key(|p| (p.direct == 0, !p.declared, &p.platform))
        .map(|p| p.platform.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_platform_is_declared_and_direct_first() {
        type Row = (&'static str, bool, u64, u64);
        let cases: [(&[Row], Option<&str>); 6] = [
            (
                &[("A", false, 3, 3), ("B", true, 0, 2), ("C", true, 1, 1)],
                Some("C"),
            ),
            (&[("A", false, 1, 1), ("B", true, 0, 2)], Some("A")),
            (&[("A", false, 0, 3), ("B", true, 0, 1)], Some("B")),
            (&[("A", false, 0, 1), ("B", true, 0, 0)], Some("A")),
            // By name, not by count.
            (&[("A", true, 1, 1), ("B", true, 2, 2)], Some("A")),
            (&[("A", true, 0, 0)], None),
        ];
        for (rows, want) in cases {
            let platforms: Vec<MapPlatform> = rows
                .iter()
                .map(|&(platform, declared, direct, any)| MapPlatform {
                    platform: platform.into(),
                    declared,
                    direct,
                    any,
                })
                .collect();
            assert_eq!(default_platform(&platforms), want, "{rows:?}");
        }
    }
}
