//! Belief rows and the statuses computed for them (SPEC 5.5 to 5.7). Each read runs once
//! over a whole page of ids, all of beliefs the reader can see.

use gecko_extension_api::ledger::clauses::{holds, in_force, in_force_at};
use gecko_extension_api::ledger::{CallOutcome, Method};
use gecko_extension_api::{ActorId, DateTime, MemId};

use crate::tql::{Params, Read, visible_to_actor};

fn each(params: Params, ids: &[MemId], body: &str) -> Read {
    params.read_each("id", ids.iter().map(|id| id.0.clone()), body)
}

/// Reads the contents of each of `ids`, with its ending in force, whether that names a
/// successor, and whether the belief holds at `now`.
///
/// The first stage finds the belief alone. In one stage with its contents, a plan made while
/// the database's statistics lag behind a large write scans every belief for each id.
pub(crate) fn rows_read(ids: &[MemId], now: DateTime) -> Read {
    each(
        Params::default().datetime("t", now),
        ids,
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  $b has title $text, has method $method, has created-at $created;
  $own isa ownership, links (owned: $b, owner: $ag), has visibility $visibility;
  $ag has agent-id $owner;
fetch {{
  \"id\": $bc, \"text\": $text, \"method\": $method, \"confidence\": $b.confidence,
  \"created\": $created, \"visibility\": $visibility, \"owner\": $owner,
  \"ending\": [
    match $e isa ending, links (ended: $b); {}
    fetch {{ \"replaced\": [ match $e links (successor: $s); fetch {{ \"since\": $s.created-at }}; ] }};
  ],
  \"holds\": [
    match $b has created-at $since; {}
    fetch {{ \"since\": $since }};
  ]
}};",
            in_force("$e"),
            holds("$b", "b", "t")
        ),
    )
}

/// Reads each of `ids` whose method needs a receipt, with the observations of a successful
/// call that it cites.
pub(crate) fn supported_read(ids: &[MemId]) -> Read {
    each(
        Params::default()
            .string("method", Method::ExternalTool.as_str())
            .string("outcome", CallOutcome::Ok.as_str()),
        ids,
        "match
  $b isa belief, has concept-id $bc, has method == $method;
  $bc == $id;
fetch {
  \"id\": $bc,
  \"receipts\": [
    match
      derivation (derived: $b, source: $o);
      $o isa observation, has call-outcome == $outcome, has created-at $at;
    fetch { \"at\": $at };
  ]
};",
    )
}

/// Reads each of `ids` once for each of its supports that `actor` can see and that is not
/// intact at `now`, with the undated ending of that support's last version, if it has one.
///
/// A last version that has not started is judged at its start, so `$t` is the later of the
/// two instants.
pub(crate) fn undermined_read(actor: &ActorId, ids: &[MemId], now: DateTime) -> Read {
    each(
        Params::default()
            .string("aid", actor.as_str())
            .datetime("now", now),
        ids,
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  {{ derivation (derived: $b, source: $s); }}
  or {{ $r isa rests-on, links (resting: $b, assumption: $s); {} }};
  $s isa belief;
  {}match
  {{ $last isa belief; $last is $s; }} or {{ let $last in later-version($s); }};
  not {{ $q isa ending, links (ended: $last), has same-claim true; {} }};
match
  $last has valid-from $from;
  {{ $from > $now; let $t = $from; }} or {{ $from <= $now; let $t = $now; }};
  not {{ {} }};
fetch {{
  \"id\": $bc,
  \"refuted\": [
    match
      $z isa ending, links (ended: $last); {}
      not {{ $z has effective-at $zx; }};
    fetch {{ \"at\": $z.created-at }};
  ]
}};",
            in_force("$r"),
            visible_to_actor("$s", "s"),
            in_force("$q"),
            holds("$last", "l", "t"),
            in_force("$z")
        ),
    )
}

/// The match clause requiring that a contradiction in force sets belief `var` against
/// another claim visible to the actor in parameter `$aid`. When `dated`, both are as recorded
/// up to `$c`. It yields one row however many contradictions there are.
///
/// One `links` never binds one player to two of its variables, so `$cp` is another claim.
pub(crate) fn contested(var: &str, dated: bool) -> String {
    let in_force = if dated {
        in_force_at("$cc", "cc", "c")
    } else {
        in_force("$cc")
    };
    format!(
        "not {{ not {{
    $cc isa contradiction, links (claim: {var}, claim: $cp);
    {in_force}
    {} }}; }};
  ",
        visible_to_actor("$cp", "cp")
    )
}

/// Reads which of `ids` are contested for `actor`, now or as recorded up to `known_at`.
pub(crate) fn contested_read(actor: &ActorId, ids: &[MemId], known_at: Option<DateTime>) -> Read {
    let mut params = Params::default().string("aid", actor.as_str());
    if let Some(c) = known_at {
        params = params.datetime("c", c);
    }
    each(
        params,
        ids,
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  {}fetch {{ \"id\": $bc }};",
            contested("$b", known_at.is_some())
        ),
    )
}
