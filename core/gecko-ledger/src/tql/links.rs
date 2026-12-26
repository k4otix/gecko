//! Contradictions and rests-on: the edges that set beliefs against each other or on each
//! other.

use gecko_extension_api::ledger::Audience;
use gecko_extension_api::{ActorId, AnomalyId, EdgeId, GraphWrite, MemId, RunContext};

use super::items::is_a;
use super::{Params, Read, run, visible_to_actor};
use crate::items::Kind;

/// Writes an anomaly, private to its filer, and its contradiction of `claims`, which are
/// two or more distinct beliefs.
pub(crate) fn contest_op(
    ctx: &RunContext,
    anomaly: &AnomalyId,
    edge: &EdgeId,
    claims: &[MemId],
) -> GraphWrite {
    let mut params = run::params(ctx)
        .string("vis", Audience::Private.as_str())
        .string("id", anomaly.as_str())
        .string("edge", edge.as_str())
        .stamp("now");
    let mut matches = String::from(run::MATCH);
    let mut players = String::new();
    for (i, claim) in claims.iter().enumerate() {
        params = params.string(&format!("c{i}"), claim.as_str());
        matches.push_str(&format!("  $b{i} isa belief, has concept-id == $c{i};\n"));
        players.push_str(&format!(", claim: $b{i}"));
    }
    params
        .write(&format!(
            "{matches}insert
  $x isa anomaly, has concept-id == $id, has created-at == $now;{}
  contradiction (hub: $x, run: $run{players}), has edge-id == $edge, has created-at == $now;",
            run::PROVENANCE
        ))
        .expecting(1)
}

/// Reads the `method` of belief `id`; no document unless `actor` can see it.
pub(crate) fn resting_read(actor: &ActorId, id: &MemId) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("id", id.as_str())
        .read(&format!(
            "match
  $x isa belief, has concept-id $xc, has method $m; $xc == $id;
  {}fetch {{ \"method\": $m }};",
            visible_to_actor("$x", "x")
        ))
}

/// Reads the `assumption` and `edge` of each rests-on of belief `resting` that is in force,
/// whoever can see the assumption.
pub(crate) fn assumed_read(resting: &MemId) -> Read {
    Params::default().string("id", resting.as_str()).read(
        "match
  $r isa belief, has concept-id == $id;
  $e isa rests-on, links (resting: $r, assumption: $a), has edge-id $i;
  not { withdrawal (withdrawn: $e); };
  $a has concept-id $c;
fetch { \"assumption\": $c, \"edge\": $i };",
    )
}

/// Writes the rests-on `edge` of belief `resting` on `assumption`.
pub(crate) fn rests_on_op(
    ctx: &RunContext,
    edge: &EdgeId,
    resting: &MemId,
    assumption: &MemId,
) -> GraphWrite {
    Params::default()
        .string("rid", ctx.run_id.to_string())
        .string("edge", edge.as_str())
        .string("resting", resting.as_str())
        .string("assumption", assumption.as_str())
        .stamp("now")
        .write(&format!(
            "match
  $run isa doc-run, has run-id == $rid;
  $r isa belief, has concept-id == $resting;
  $a has concept-id == $assumption; {}
insert rests-on (run: $run, resting: $r, assumption: $a), has edge-id == $edge,
    has created-at == $now;",
            is_a("$a", Kind::SUPPORT)
        ))
        .expecting(1)
}
