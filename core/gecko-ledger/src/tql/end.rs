//! Endings and withdrawals, and the embedding pair a belief loses and regains with them.

use gecko_extension_api::{ActorId, DateTime, EdgeId, GraphWrite, MemId, RunContext};

use super::items::is_a;
use super::{Params, Read, visible_to_actor};
use crate::embed::Embedding;
use crate::items::Kind;

/// Reads each of the beliefs `ids` that `actor` can see: its contents, its ending in force
/// and the types of the relations it plays a role in. A hidden successor shows only as one
/// row of `replaced`.
pub(crate) fn beliefs_read(actor: &ActorId, ids: &[MemId]) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc, has title $text, has method $method, has valid-from $from;
  $bc == $id;
  $own isa ownership, links (owned: $b), has visibility $visibility;
  {}fetch {{
  \"id\": $bc, \"text\": $text, \"method\": $method, \"visibility\": $visibility,
  \"from\": $from, \"to\": $b.valid-to, \"model\": $b.embedding-model,
  \"ending\": [
    match
      $e isa ending, links (ended: $b), has edge-id $edge;
      not {{ withdrawal (withdrawn: $e); }};
    fetch {{
      \"edge\": $edge,
      \"replaced\": [ match $e links (successor: $r); fetch {{ \"since\": $r.created-at }}; ],
      \"successor\": [
        match $e links (successor: $s); $s has concept-id $sc;
        {}fetch {{ \"id\": $sc }};
      ]
    }};
  ],
  \"relations\": [
    match $rel links ($b); $rel isa! $type; let $label = label($type);
    select $label; distinct;
    fetch {{ \"label\": $label }};
  ]
}};",
            visible_to_actor("$b", "b"),
            visible_to_actor("$s", "next")
        ),
    )
}

/// Reads the `id` of each assumption belief `id` has in force and `actor` can see.
pub(crate) fn assumptions_read(actor: &ActorId, id: &MemId) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("id", id.as_str())
        .read(&format!(
            "match
  $b isa belief, has concept-id == $id;
  $r isa rests-on, links (resting: $b, assumption: $x);
  not {{ withdrawal (withdrawn: $r); }};
  $x has concept-id $xc; {}
  {}fetch {{ \"id\": $xc }};",
            is_a("$x", Kind::SUPPORT),
            visible_to_actor("$x", "x")
        ))
}

/// Reads the edge that `id` names, by its own id or by that of its anomaly: its type, who
/// wrote it, whether it is withdrawn and the items it links.
pub(crate) fn edge_read(id: &str) -> Read {
    Params::default().string("id", id).read(&format!(
        "match
  {{ $e has edge-id == $id; }}
  or {{ $e isa contradiction, links (hub: $h); $h has concept-id == $id; }};
  {}
  $e isa! $type, has edge-id $edge, links ($run); $run isa doc-run;
  let $kind = label($type);
fetch {{
  \"kind\": $kind, \"edge\": $edge, \"actor\": $run.run-actor, \"class\": $run.actor-class,
  \"withdrawals\": [
    match $w isa withdrawal, links (withdrawn: $e);
    fetch {{ \"at\": $w.created-at }};
  ],
  \"players\": [
    match
      $e links ($role: $p); $p isa memory-item, has concept-id $pc;
      let $rl = label($role);
    fetch {{ \"role\": $rl, \"id\": $pc }};
  ]
}};",
        is_a("$e", Kind::EDGE)
    ))
}

/// An ending to write.
pub(crate) struct NewEnding<'a> {
    pub(crate) edge: &'a EdgeId,
    pub(crate) ended: &'a MemId,
    pub(crate) successor: Option<&'a MemId>,
    pub(crate) effective_at: Option<DateTime>,
    pub(crate) same_claim: bool,
    pub(crate) reason: Option<&'a str>,
}

/// Writes `ending` for the run of `ctx`. The successor must be in the graph or in an
/// earlier op of the batch.
pub(crate) fn ending_op(ctx: &RunContext, ending: &NewEnding<'_>) -> GraphWrite {
    let mut params = edge_params(ctx, ending.edge).string("ended", ending.ended.as_str());
    let mut matches = String::from("$b isa belief, has concept-id == $ended;");
    let mut players = String::from("ended: $b");
    let mut optional = String::new();
    if let Some(successor) = ending.successor {
        params = params.string("successor", successor.as_str());
        matches.push_str(" $s isa belief, has concept-id == $successor;");
        players.push_str(", successor: $s");
    }
    if let Some(effective_at) = ending.effective_at {
        params = params.datetime("effective", effective_at);
        optional.push_str(", has effective-at == $effective");
    }
    if ending.same_claim {
        optional.push_str(", has same-claim true");
    }
    if let Some(reason) = ending.reason {
        params = params.string("reason", reason);
        optional.push_str(", has reason == $reason");
    }
    params
        .write(&format!(
            "match
  $run isa doc-run, has run-id == $rid;
  {matches}
insert ending ({players}, run: $run), has edge-id == $edge, has created-at == $now{optional};"
        ))
        .expecting(1)
}

/// Writes, for the run of `ctx`, that belief `resting` assumes the item `assumption`.
pub(crate) fn rests_on_op(
    ctx: &RunContext,
    edge: &EdgeId,
    resting: &MemId,
    assumption: &MemId,
) -> GraphWrite {
    edge_params(ctx, edge)
        .string("resting", resting.as_str())
        .string("assumption", assumption.as_str())
        .write(&format!(
            "match
  $run isa doc-run, has run-id == $rid;
  $b isa belief, has concept-id == $resting;
  $x has concept-id == $assumption; {}
insert rests-on (resting: $b, assumption: $x, run: $run),
  has edge-id == $edge, has created-at == $now;",
            is_a("$x", Kind::SUPPORT)
        ))
        .expecting(1)
}

/// Withdraws `edge` for the run of `ctx`.
pub(crate) fn withdrawal_op(ctx: &RunContext, edge: &EdgeId, reason: Option<&str>) -> GraphWrite {
    let mut params = edge_params(ctx, edge);
    let mut optional = "";
    if let Some(reason) = reason {
        params = params.string("reason", reason);
        optional = ", has reason == $reason";
    }
    params
        .write(&format!(
            "match
  $run isa doc-run, has run-id == $rid;
  $e has edge-id == $edge;
insert withdrawal (withdrawn: $e, run: $run), has created-at == $now{optional};"
        ))
        .expecting(1)
}

/// The run, the edge's id and the batch's stamp.
fn edge_params(ctx: &RunContext, edge: &EdgeId) -> Params {
    Params::default()
        .string("rid", ctx.run_id.to_string())
        .string("edge", edge.as_str())
        .stamp("now")
}

/// Removes the embedding pair of belief `id`, if it has one, unless `effective_at`, when
/// its ending takes effect, is later than the batch's stamp: until then it holds, and a
/// recall must find it.
pub(crate) fn remove_embedding_op(id: &MemId, effective_at: Option<DateTime>) -> GraphWrite {
    let mut params = Params::default().string("id", id.as_str());
    let mut due = "";
    if let Some(effective_at) = effective_at {
        params = params.datetime("effective", effective_at).stamp("now");
        due = " $effective <= $now;";
    }
    params.write(&format!(
        "match
  $b isa belief, has concept-id == $id, has belief-embedding $v, has embedding-model $m;{due}
delete has $v of $b; has $m of $b;"
    ))
}

/// Gives belief `id` the pair `embedding`, unless it has one of the same model.
pub(crate) fn restore_embedding_op(id: &MemId, embedding: &Embedding) -> GraphWrite {
    Params::default()
        .string("id", id.as_str())
        .vector("embedding", embedding.vector.clone())
        .string("model", embedding.model.as_str())
        .write(
            "match
  $b isa belief, has concept-id == $id;
  not { $b has embedding-model == $model; };
update $b has belief-embedding == $embedding, has embedding-model == $model;",
        )
}
