//! What rests on a belief that ended.

use gecko_extension_api::{ActorId, MemId};

use super::{Params, Read, visible_to_actor};

/// Reads the ids of the beliefs visible to `actor` that cite or rest on belief `ended` or on an
/// earlier version of it, sorted.
pub(crate) fn dependents_read(actor: &ActorId, ended: &MemId) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("ended", ended.as_str())
        .read(&format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $ended;
match
  {{ $x isa belief; $x is $b; }} or {{ let $x in earlier-version($b); }};
match
  let $d in direct-dependents($x);
match
  $d has concept-id $id;
  {}select $id; distinct; sort $id asc;
fetch {{ \"id\": $id }};",
            visible_to_actor("$d", "d")
        ))
}
