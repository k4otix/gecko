//! Derivations, origins and node kinds, for a provenance walk. Every id these reads take is
//! of an item the walk has reached, and so one the reader may see.

use gecko_extension_api::{ActorId, MemId};

use crate::tql::{Params, Read, visible_to_actor};

fn each(params: Params, ids: &[MemId], body: &str) -> Read {
    params.read_each("id", ids.iter().map(|id| id.0.clone()), body)
}

/// Reads the derivation of each of `ids` that is a derived belief: its method, its
/// confidence and the sources `actor` may be told of. Those are the ones they can see, and
/// every observation, which a belief they can see cites.
pub(crate) fn derivations_read(actor: &ActorId, ids: &[MemId]) -> Read {
    each(
        Params::default().string("aid", actor.as_str()),
        ids,
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  $d isa derivation, links (derived: $b); $b has method $method;
fetch {{
  \"id\": $bc, \"method\": $method, \"confidence\": $b.confidence,
  \"sources\": [
    match $d links (source: $s); $s has concept-id $sc;
      {{ $s isa observation; }} or {{ {} }};
    fetch {{ \"id\": $sc }};
  ]
}};",
            visible_to_actor("$s", "s")
        ),
    )
}

/// Reads which of `ids` are beliefs.
pub(crate) fn beliefs_read(ids: &[MemId]) -> Read {
    each(
        Params::default(),
        ids,
        "match
  $b isa belief, has concept-id $bc; $bc == $id;
fetch { \"id\": $bc };",
    )
}

/// Reads the origins of each of `ids` that are of type `ty`, identified by `attribute`.
pub(crate) fn origins_read(ids: &[MemId], ty: &str, attribute: &str) -> Read {
    each(
        Params::default(),
        ids,
        &format!(
            "match
  $n isa memory-item, has concept-id $nc; $nc == $id;
match
  $l isa source-link, links (memory: $n, origin: $o);
  $o isa {ty}, has {attribute} $v;
fetch {{ \"id\": $nc, \"origin\": $v, \"kind\": $l.origin-kind }};"
        ),
    )
}

/// Reads the id of each recall that informed one of `ids`.
pub(crate) fn informed_by_read(ids: &[MemId]) -> Read {
    each(
        Params::default(),
        ids,
        "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  informs-synthesis (retrieval: $r, synthesized: $b); $r has concept-id $rc;
fetch { \"id\": $bc, \"recall\": $rc };",
    )
}
