//! The adversaries and software that a name finds or that use one technique.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::GraphReader;

use super::catalog::{cut_chars, enrich, matching};
use super::links::{ATTACK, attack_source, by_attack};
use super::procedures_read::no_technique;
use super::request::MAX_NAME_CHARS;
use super::{
    DetectError, RowUse, StixRow, ThreatObject, ThreatRow, Threats, ThreatsRequest,
    ThroughCampaign, field, live, live_replacements, read, retired_technique_message,
};
use crate::intel::read::Access;
use crate::procedures::resolve_techniques;

/// The threats that `req` selects, the closest matches first. A group or threat actor uses a
/// technique when it does so itself or a live campaign attributed to it does; what only its
/// software can do is not its own use, and selects the software alone. Refuses a technique
/// that is unknown or no longer live, which an empty list would hide.
pub async fn threats(
    graph: &dyn GraphReader,
    _access: Access,
    req: &ThreatsRequest,
) -> Result<Threats, DetectError> {
    let users = match &req.technique {
        None => None,
        Some(id) => Some(users_of(graph, &live_technique(graph, id).await?).await?),
    };
    let mut rows: Vec<StixRow> = matching(graph, &req.filter)
        .await?
        .into_iter()
        .map(|(_, row)| row)
        .filter(|row| {
            users
                .as_ref()
                .is_none_or(|u| u.contains_key(&row.concept_id))
        })
        .collect();
    let total = rows.len() as u64;
    rows.truncate(req.limit.get());
    enrich(graph, &mut rows).await?;
    let threats = rows
        .into_iter()
        .map(|mut row| {
            row.description = None;
            let used = users.as_ref().and_then(|u| u.get(&row.concept_id)).cloned();
            ThreatRow {
                matched_name: row.matched_name.take(),
                matched_in: None,
                object: ThreatObject::of(row),
                used,
                named_together: vec![],
            }
        })
        .collect::<Vec<_>>();
    let attack = attack_source(graph).await?;
    Ok(Threats {
        total,
        withheld_sources: 0,
        sources: if threats.is_empty() {
            vec![]
        } else {
            vec![attack]
        },
        named_together_only: req.technique.as_ref().map(|_| 0),
        threats,
    })
}

impl ThreatObject {
    /// What ATT&CK has as `row`.
    pub(super) fn of(row: StixRow) -> ThreatObject {
        ThreatObject {
            id: row.concept_id.clone(),
            concept_id: Some(row.concept_id),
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
            sources: vec![ATTACK.into()],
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

/// Who uses the technique `concept_id`, by concept id.
async fn users_of(
    graph: &dyn GraphReader,
    concept_id: &str,
) -> Result<BTreeMap<String, RowUse>, DetectError> {
    let mut users: BTreeMap<String, RowUse> = BTreeMap::new();
    let direct = "given $t: string; \
         match uses (user: $u, used: $o); $o has concept-id $oc; $oc == $t; \
         fetch { \"user\": $u.concept-id };";
    for row in read(graph, direct, &["t"], &[concept_id]).await? {
        users.entry(field(&row, "user")?).or_default().direct = Some(by_attack());
    }
    let through_campaigns = format!(
        "given $t: string; \
         match uses (user: $c, used: $o); $o has concept-id $oc; $oc == $t; \
               $c isa campaign, has concept-id $cc; {} \
               attributed-to (attributee: $c, actor: $a); {} \
         fetch {{ \"user\": $a.concept-id, \"campaign\": $cc }};",
        live("c"),
        live("a"),
    );
    for row in read(graph, &through_campaigns, &["t"], &[concept_id]).await? {
        let campaign = ThroughCampaign {
            id: field(&row, "campaign")?,
            link: by_attack(),
            attributed: by_attack(),
        };
        users
            .entry(field(&row, "user")?)
            .or_default()
            .campaigns
            .push(campaign);
    }
    for user in users.values_mut() {
        user.campaigns.sort_by(|a, b| a.id.cmp(&b.id));
        user.campaigns.dedup();
    }
    Ok(users)
}
