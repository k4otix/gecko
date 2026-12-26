//! What a belief card shows beside the belief's row.

use gecko_extension_api::ledger::clauses::in_force;
use gecko_extension_api::{ActorId, MemId};

use crate::tql::{Params, Read, visible_to_actor};

/// Reads the window of belief `id`, all its endings with their withdrawals, and its other
/// edges in force, each only when `actor` can see the item at its other end. A hidden
/// successor is missing from its ending.
pub(crate) fn card_read(actor: &ActorId, id: &MemId) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("id", id.as_str())
        .read(&format!(
            "match
  $b isa belief, has concept-id == $id, has valid-from $from, has created-at $created;
fetch {{
  \"from\": $from, \"to\": $b.valid-to, \"created\": $created,
  \"endings\": [
    match
      $e isa ending, links (ended: $b, run: $er), has edge-id $ei, has created-at $ea;
      $er has run-id $erid, has run-actor $era;
    fetch {{
      \"edge\": $ei, \"at\": $ea, \"run\": $erid, \"actor\": $era,
      \"effective\": $e.effective-at, \"same_claim\": $e.same-claim, \"reason\": $e.reason,
      \"withdrawal\": [
        match $w isa withdrawal, links (withdrawn: $e);
        fetch {{ \"at\": $w.created-at }};
      ],
      \"successor\": [
        match $e links (successor: $s); $s has concept-id $sc;
        {}fetch {{ \"id\": $sc }};
      ]
    }};
  ],
  \"replaces\": [
    match
      $p isa ending, links (ended: $o, successor: $b), has edge-id $pi, has created-at $pa;
      {} $o has concept-id $oc;
      {}fetch {{
      \"edge\": $pi, \"at\": $pa, \"id\": $oc,
      \"effective\": $p.effective-at, \"same_claim\": $p.same-claim, \"reason\": $p.reason
    }};
  ],
  \"rests_on\": [
    match
      $r isa rests-on, links (resting: $b, assumption: $a, run: $rr),
        has edge-id $ri, has created-at $ra;
      {} $a has concept-id $ac; $rr has run-actor $rra;
      {}fetch {{ \"edge\": $ri, \"at\": $ra, \"id\": $ac, \"actor\": $rra }};
  ],
  \"contradictions\": [
    match
      $k isa contradiction, links (hub: $h, claim: $b, claim: $c),
        has edge-id $ki, has created-at $ka;
      {} $h has concept-id $hc; $c has concept-id $cc;
      {}fetch {{ \"edge\": $ki, \"at\": $ka, \"anomaly\": $hc, \"peer\": $cc }};
  ],
  \"retrievals\": [
    match informs-synthesis (synthesized: $b, retrieval: $v); $v isa retrieval-event;
    fetch {{ \"method\": $v.retrieval-method }};
  ]
}};",
            visible_to_actor("$s", "s"),
            in_force("$p"),
            visible_to_actor("$o", "o"),
            in_force("$r"),
            visible_to_actor("$a", "a"),
            in_force("$k"),
            visible_to_actor("$c", "c"),
        ))
}
