//! What holds, what held, and what depends on a belief (SPEC 5.1 to 5.4), and below it the
//! queries of the views.

use gecko_extension_api::ledger::clauses::{held, holds};
use gecko_extension_api::{ActorId, DateTime, MemId};

use super::{Params, Read, visible_to_actor};

pub(crate) mod card;
pub(crate) mod domain_edges;
pub(crate) mod linked;
pub(crate) mod list;
pub(crate) mod observations;
pub(crate) mod provenance;
pub(crate) mod recalls;
pub(crate) mod rows;
pub(crate) mod runs;

/// The match clause requiring every memory item that relation `var` links to be visible to
/// the actor in parameter `$aid`. Each use in one query needs its own `tag`.
pub(crate) fn shows_every_item(var: &str, tag: &str) -> String {
    format!(
        "not {{ {var} links ($si{tag}); $si{tag} isa memory-item;
          not {{ {} }}; }};
  ",
        visible_to_actor(&format!("$si{tag}"), &format!("i{tag}"))
    )
}

/// Reads the `id` of each belief visible to the actor in `params` that `clause` accepts as
/// `$b`, the latest start first and then by id.
fn believed_read(params: Params, clause: &str) -> Read {
    params.read(&format!(
        "match
  $b isa belief, has concept-id $id, has valid-from $from;
  {clause}{}sort $from desc, $id asc;
fetch {{ \"id\": $id }};",
        visible_to_actor("$b", "b")
    ))
}

/// Reads the beliefs `actor` can see that hold at `t`.
pub(crate) fn believed_at_read(actor: &ActorId, t: DateTime) -> Read {
    let params = Params::default()
        .string("aid", actor.as_str())
        .datetime("t", t);
    believed_read(params, &holds("$b", "b", "t"))
}

/// Reads the beliefs `actor` can see that held at `t`, by what was recorded up to `c`.
pub(crate) fn believed_as_of_read(actor: &ActorId, t: DateTime, c: DateTime) -> Read {
    let params = Params::default()
        .string("aid", actor.as_str())
        .datetime("t", t)
        .datetime("c", c);
    believed_read(params, &held("$b", "b", "t", "c"))
}

/// Reads the `id` of each belief in the blast radius of belief `root`, itself left out, that
/// `actor` can see and that holds at `t`, sorted.
pub(crate) fn blast_radius_read(actor: &ActorId, root: &MemId, t: DateTime) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("root", root.as_str())
        .datetime("t", t)
        .read(&format!(
            "match
  $r isa belief, has concept-id == $root;
  let $b, $depends in blast-walk($r); $depends == true;
  $b has concept-id $id; $id != $root;
  {}{}sort $id asc;
fetch {{ \"id\": $id }};",
            holds("$b", "b", "t"),
            visible_to_actor("$b", "b")
        ))
}
