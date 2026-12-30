//! The adversaries and software that a name finds or that use one technique.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::GraphReader;

use super::catalog::{cut_chars, enrich, matching};
use super::procedures_read::no_technique;
use super::{
    DetectError, StixRow, ThreatRow, Threats, ThreatsRequest, UsedBy, field, live,
    live_replacements, opt_str, read, retired_technique_message,
};
use crate::procedures::resolve_techniques;

/// The longest title a threat shows, in characters.
const MAX_TITLE_CHARS: usize = 200;

/// The threats that `req` selects, the closest matches first. A group or threat actor uses a
/// technique when it does so itself or a live campaign attributed to it does; what only its
/// software can do is not its own use, and selects the software alone. Refuses a technique
/// that is unknown or no longer live, which an empty list would hide.
pub async fn threats(
    graph: &dyn GraphReader,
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
            row.title = row.title.map(|t| cut_chars(&t, MAX_TITLE_CHARS));
            row.description = None;
            let used = users.as_ref().and_then(|u| u.get(&row.concept_id)).cloned();
            ThreatRow { object: row, used }
        })
        .collect();
    Ok(Threats { total, threats })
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
) -> Result<BTreeMap<String, UsedBy>, DetectError> {
    let mut users: BTreeMap<String, UsedBy> = BTreeMap::new();
    let direct = "given $t: string; \
         match uses (user: $u, used: $o); $o has concept-id $oc; $oc == $t; \
         fetch { \"user\": $u.concept-id };";
    for row in read(graph, direct, &["t"], &[concept_id]).await? {
        users.entry(field(&row, "user")?).or_default().direct = true;
    }
    let through_campaigns = format!(
        "given $t: string; \
         match uses (user: $c, used: $o); $o has concept-id $oc; $oc == $t; \
               $c isa campaign, has concept-id $cc; {} \
               attributed-to (attributee: $c, actor: $a); {} \
         fetch {{ \"user\": $a.concept-id, \"campaign\": $cc, \"attack_id\": $c.attack-id }};",
        live("c"),
        live("a"),
    );
    for row in read(graph, &through_campaigns, &["t"], &[concept_id]).await? {
        let campaign = match opt_str(&row, "attack_id") {
            Some(id) => id,
            None => field(&row, "campaign")?,
        };
        users
            .entry(field(&row, "user")?)
            .or_default()
            .campaigns
            .push(campaign);
    }
    for user in users.values_mut() {
        user.campaigns.sort();
        user.campaigns.dedup();
    }
    Ok(users)
}
