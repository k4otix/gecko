//! What a view shows of a recall.

use gecko_extension_api::{ActorId, MemId};

use crate::tql::{Params, Read, visible_to_actor};

/// Reads each recall of `ids`: whether `actor` owns it, and of the beliefs `actor` can see,
/// those it surfaced, those it informed and what the latter cite.
pub(crate) fn recalls_read(actor: &ActorId, ids: &[MemId]) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $r isa retrieval-event, has concept-id $rc; $rc == $id;
fetch {{
  \"id\": $rc, \"at\": $r.event-time, \"method\": $r.retrieval-method,
  \"candidates\": $r.candidate-count,
  \"mine\": [
    match $own isa ownership, links (owned: $r, owner: $ag); $ag has agent-id == $aid;
    fetch {{ \"at\": $r.event-time }};
  ],
  \"surfaced\": [
    match $sf isa surfaced, links (surfacer: $r, item: $it); $it has concept-id $itc;
      {}fetch {{ \"id\": $itc, \"similarity\": $sf.similarity-score }};
  ],
  \"informed\": [
    match informs-synthesis (retrieval: $r, synthesized: $ib); $ib has concept-id $ibc;
      {}fetch {{ \"id\": $ibc }};
  ],
  \"cited\": [
    match
      informs-synthesis (retrieval: $r, synthesized: $ub);
      {}derivation (derived: $ub, source: $u); $u has concept-id $uc;
    fetch {{ \"id\": $uc }};
  ]
}};",
            visible_to_actor("$it", "it"),
            visible_to_actor("$ib", "ib"),
            visible_to_actor("$ub", "ub")
        ),
    )
}
