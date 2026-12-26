//! The beliefs linked to a concept.

use std::collections::BTreeSet;

use gecko_extension_api::{ActorId, MemId};

use super::shows_every_item;
use crate::tql::{Params, Read};

/// Reads the ids of at most `limit` beliefs that `actor` can see and that a relation whose
/// exact type is in `relations`, not empty, links to `concept`, the greatest id first.
///
/// `reduce … groupby` makes them distinct; `distinct` would keep one row per branch of the
/// disjunction over the labels.
pub(crate) fn linked_read(
    actor: &ActorId,
    concept: &str,
    relations: &BTreeSet<String>,
    limit: usize,
) -> Read {
    let (params, links) = links(actor, concept, relations);
    params.read(&format!(
        "match
  $b isa belief, has concept-id $bc;
  {links}reduce $links = count groupby $bc;
sort $bc desc; limit {limit};
fetch {{ \"id\": $bc }};"
    ))
}

/// Reads the label of each relation in `relations`, not empty, that links one of the beliefs
/// `ids` to `concept`.
pub(crate) fn labels_read(
    actor: &ActorId,
    concept: &str,
    relations: &BTreeSet<String>,
    ids: &[MemId],
) -> Read {
    let (params, links) = links(actor, concept, relations);
    params.read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  {links}fetch {{ \"id\": $bc, \"relation\": $label }};"
        ),
    )
}

/// The match clause binding `$label` to the type of each relation that links belief `$b` to
/// `concept` and hides no item from `actor`, the belief included, with its parameters.
fn links(actor: &ActorId, concept: &str, relations: &BTreeSet<String>) -> (Params, String) {
    let mut params = Params::default()
        .string("aid", actor.as_str())
        .string("concept", concept);
    let mut branches = Vec::new();
    for (i, label) in relations.iter().enumerate() {
        params = params.string(&format!("label{i}"), label);
        branches.push(format!("{{ $label == $label{i}; }}"));
    }
    let clause = format!(
        "$k isa concept, has concept-id == $concept;
  $r isa! $rt, links ($k); $r links ($b);
  let $label = label($rt); {};
  {}",
        branches.join(" or "),
        shows_every_item("$r", "r")
    );
    (params, clause)
}
