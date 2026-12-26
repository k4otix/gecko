//! The beliefs linked to a concept: those that a relation, of a given set of types, links it
//! to.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::EpistemicError;
use serde::{Deserialize, Serialize};

use super::rows::{BeliefRow, rows};
use super::{ReadScope, ids};
use crate::{Result, row, tql};

/// One belief linked to a concept, and the relations linking it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LinkedBelief {
    #[serde(flatten)]
    pub belief: BeliefRow,
    /// The labels of the relations linking it to the concept, sorted and distinct.
    pub relations: Vec<String>,
}

/// The beliefs linked to a concept, newest first by id, and whether more are visible.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LinkedBeliefs {
    pub beliefs: Vec<LinkedBelief>,
    /// Whether more than the cap are visible.
    pub truncated: bool,
}

/// The beliefs the scope's actor can see that a relation, whose exact type is in
/// `relations`, links to the concept `concept_id`: newest first by id, at most `cap`. A
/// relation that also links an item hidden from the actor does not count.
///
/// It reads the ids of at most `cap + 1` beliefs first, so a heavily referenced concept never
/// reads every pair.
pub async fn linked_beliefs(
    scope: &ReadScope<'_>,
    concept_id: &str,
    relations: &BTreeSet<String>,
    cap: NonZeroUsize,
) -> Result<LinkedBeliefs> {
    if relations.is_empty() {
        return Ok(LinkedBeliefs {
            beliefs: Vec::new(),
            truncated: false,
        });
    }
    let cap = cap.get();
    // Within TypeQL's integers, whatever the cap.
    let limit = cap.saturating_add(1).min(i64::MAX as usize);
    let read = tql::reads::linked::linked_read(scope.actor, concept_id, relations, limit);
    let mut ids = ids(scope.snapshot, read).await?;
    let truncated = ids.len() > cap;
    ids.truncate(cap);

    let docs = tql::reads::linked::labels_read(scope.actor, concept_id, relations, &ids)
        .run(scope.snapshot)
        .await?;
    let mut labels: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for doc in &docs {
        labels
            .entry(row::string(doc, "id")?)
            .or_default()
            .insert(row::string(doc, "relation")?);
    }
    let beliefs = rows(scope, &ids, None)
        .await?
        .into_iter()
        .map(|belief| {
            let relations = labels.get(belief.id.as_str()).ok_or_else(|| {
                EpistemicError::Storage(format!(
                    "linked belief `{}` has no linking relation",
                    belief.id
                ))
            })?;
            Ok(LinkedBelief {
                relations: relations.iter().map(|&label| label.to_owned()).collect(),
                belief,
            })
        })
        .collect::<Result<_>>()?;
    Ok(LinkedBeliefs { beliefs, truncated })
}
