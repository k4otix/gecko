//! The beliefs linked to a concept: those at the other end of a relation, of a
//! given set of types, that the concept plays a role in.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::EpistemicError;
use serde::{Deserialize, Serialize};

use super::list::{BeliefRow, Contested, rows};
use super::{IdParams, ReadScope, Result, per_id};
use crate::tql::visible_to_actor;
use crate::writer::required_str;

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

/// The beliefs visible to the scope's actor linked to the concept `concept_id` by a
/// relation whose exact type is in `relations`, newest first by id, at most `cap`.
///
/// It reads in two bounded steps: the ids of at most `cap + 1` linked beliefs, so a
/// heavily referenced concept never reads every pair, then the relation labels and
/// the row of each kept id.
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
    let mut ids = linked_ids(scope, concept_id, relations, cap).await?;
    let truncated = ids.len() > cap.get();
    ids.truncate(cap.get());
    if ids.is_empty() {
        return Ok(LinkedBeliefs {
            beliefs: Vec::new(),
            truncated,
        });
    }

    let mut p = IdParams::new();
    p.s("concept", concept_id);
    let filter = label_filter(relations, |name, label| p.s(name, label.to_string()));
    let docs = per_id(
        scope,
        &ids,
        p,
        &format!(
            "match $b isa belief, has concept-id $bid; $bid == $id;
             $c isa concept, has concept-id $cid; $cid == $concept;
             $r isa! $rt, links ($c); $r links ($b);
             let $rl = label($rt);
             {filter}
             fetch {{ \"id\": $bid, \"rl\": $rl }};"
        ),
    )
    .await?;
    let mut pairs = Vec::new();
    for (id, ds) in docs {
        for d in ds {
            pairs.push((id.clone(), required_str(&d, "rl")?));
        }
    }
    let mut grouped: HashMap<String, Vec<String>> = group(pairs).into_iter().collect();
    let rows = rows(scope, &ids, Contested::Read { known_at: None }).await?;
    let beliefs = rows
        .into_iter()
        .map(|belief| {
            let relations = grouped.remove(&belief.id).ok_or_else(|| {
                EpistemicError::Storage(format!(
                    "linked belief `{}` has no linking relation",
                    belief.id
                ))
            })?;
            Ok(LinkedBelief { belief, relations })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(LinkedBeliefs { beliefs, truncated })
}

/// The ids of the visible beliefs linked to `concept_id` by a relation in
/// `relations`, distinct, newest first, at most `cap + 1`. The ids are made distinct
/// by `reduce … groupby`: TypeDB 3.15's `select; distinct;` keeps one row per branch
/// of the relation-label disjunction, so a belief linked by two labels came twice.
async fn linked_ids(
    scope: &ReadScope<'_>,
    concept_id: &str,
    relations: &BTreeSet<String>,
    cap: NonZeroUsize,
) -> Result<Vec<String>> {
    let mut p = scope.params();
    p.s("concept", concept_id);
    let filter = label_filter(relations, |name, label| p.s(name, label.to_string()));
    let body = format!(
        "match $c isa concept, has concept-id $cid; $cid == $concept;
         $r isa! $rt, links ($c); $r links ($b);
         $b isa belief, has concept-id $bid;
         let $rl = label($rt);
         {filter}
         {visible}reduce $links = count groupby $bid;
         sort $bid desc; limit {limit};
         fetch {{ \"id\": $bid }};",
        visible = visible_to_actor("$b", "v"),
        // `cap` is a validated integer; TypeQL takes it inline. One past the cap says
        // whether more are visible; capped to TypeQL's range.
        limit = cap.get().saturating_add(1).min(i64::MAX as usize)
    );
    let (query, vars, row) = p.read(&body);
    let docs = scope.graph.read(&query, &vars, &row).await?;
    docs.iter().map(|d| required_str(d, "id")).collect()
}

/// A clause requiring `$rl` to equal one of `relations`, each bound as a string
/// parameter through `bind(name, label)`.
fn label_filter(relations: &BTreeSet<String>, mut bind: impl FnMut(&str, &str)) -> String {
    let branches: Vec<String> = relations
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let name = format!("rel{i}");
            bind(&name, label);
            format!("{{ $rl == ${name}; }}")
        })
        .collect();
    format!("{};", branches.join(" or "))
}

/// `(belief id, relation label)` pairs grouped into one entry per belief, newest
/// first by id, each with its labels sorted and distinct.
fn group(pairs: impl IntoIterator<Item = (String, String)>) -> Vec<(String, Vec<String>)> {
    let mut by_id: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, label) in pairs {
        by_id.entry(id).or_default().insert(label);
    }
    by_id
        .into_iter()
        .rev()
        .map(|(id, labels)| (id, labels.into_iter().collect()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::group;

    #[test]
    fn pairs_group_into_one_entry_per_belief() {
        let pairs = [
            ("b2", "source-link"),
            ("b1", "x"),
            ("b2", "resolves"),
            ("b2", "source-link"),
        ]
        .map(|(b, r)| (b.to_string(), r.to_string()));
        let grouped = group(pairs);
        let want: Vec<(String, Vec<String>)> = vec![
            ("b2".into(), vec!["resolves".into(), "source-link".into()]),
            ("b1".into(), vec!["x".into()]),
        ];
        assert_eq!(grouped, want);
    }
}
