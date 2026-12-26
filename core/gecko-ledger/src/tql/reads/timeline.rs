//! The events of the timeline, each kind paged on its own.

use gecko_extension_api::ActorId;

use super::anomalies::sees_two_claims;
use super::shows_every_item;
use crate::reads::{EventKind, TimelineKey};
use crate::tql::{Params, Read, visible_to_actor};

/// Reads at most `limit` endings, withdrawn ones included, whose beliefs `actor` can all
/// see: the newest that come behind `after`.
pub(crate) fn ends_read(actor: &ActorId, after: Option<&TimelineKey>, limit: usize) -> Read {
    let (params, after) = behind(actor, EventKind::End, after);
    params.read(&format!(
        "match
  $e isa ending, links (ended: $b), has edge-id $edge, has created-at $at;
  {after}{}sort $at desc, $edge desc; limit {limit};
match
  $b has concept-id $bc;
  $e links (run: $run); $run has run-id $rid, has run-actor $actor;
fetch {{
  \"edge\": $edge, \"at\": $at, \"belief\": $bc, \"run\": $rid, \"actor\": $actor,
  \"effective\": $e.effective-at, \"same_claim\": $e.same-claim, \"reason\": $e.reason,
  \"successor\": [
    match $e links (successor: $s); $s has concept-id $sc;
    fetch {{ \"id\": $sc }};
  ]
}};",
        shows_every_item("$e", "e")
    ))
}

/// Reads at most `limit` withdrawals that `actor` can see: the newest that come behind
/// `after`, each with the items its edge links that `actor` can see. The withdrawal of a
/// contradiction shows with two of its claims, any other with every item of its edge.
pub(crate) fn withdrawals_read(actor: &ActorId, after: Option<&TimelineKey>, limit: usize) -> Read {
    let (params, after) = behind(actor, EventKind::Withdrawal, after);
    params.read(&format!(
        "match
  $w isa withdrawal, links (withdrawn: $e), has created-at $at;
  $e has edge-id $edge;
  {after}not {{ not {{
    {{ $e isa contradiction; {} }}
    or {{ {{ $e isa ending; }} or {{ $e isa rests-on; }}; {} }};
  }}; }};
sort $at desc, $edge desc; limit {limit};
match
  $e isa! $type; let $kind = label($type);
  $w links (run: $run); $run has run-id $rid, has run-actor $actor;
fetch {{
  \"edge\": $edge, \"at\": $at, \"kind\": $kind, \"run\": $rid, \"actor\": $actor,
  \"reason\": $w.reason,
  \"items\": [
    match
      $e links ($i); {{ $i isa belief; }} or {{ $i isa episode; }};
      $i has concept-id $ic;
      {}fetch {{ \"id\": $ic }};
  ]
}};",
        sees_two_claims("$e", "w", |_, _| String::new()),
        shows_every_item("$e", "e"),
        visible_to_actor("$i", "i")
    ))
}

/// The match clause keeping the events of `kind`, at `$at` with the edge id `$edge`, that
/// come behind `after`, and the parameters it shares with the actor's.
fn behind(actor: &ActorId, kind: EventKind, after: Option<&TimelineKey>) -> (Params, String) {
    let params = Params::default().string("aid", actor.as_str());
    let Some(after) = after else {
        return (params, String::new());
    };
    let params = params.datetime("after_at", after.created_at);
    match kind.cmp(&after.kind) {
        std::cmp::Ordering::Less => (params, "$at < $after_at;\n  ".into()),
        std::cmp::Ordering::Equal => (
            params.string("after_edge", after.edge_id.as_str()),
            "{ $at < $after_at; } or { $at == $after_at; $edge < $after_edge; };\n  ".into(),
        ),
        std::cmp::Ordering::Greater => (params, "$at <= $after_at;\n  ".into()),
    }
}
