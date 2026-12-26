//! Observations: the one rule of who may read a receipt, and its reads.

use gecko_extension_api::{ActorId, MemId};

use crate::tql::{Params, Read, visible_to_actor};

/// The match clause requiring observation `var` to be one that the actor in parameter `$aid`
/// may read: its own, or one that a belief they can see cites (SPEC 3.3). Each use in one
/// query needs its own `tag`.
pub(crate) fn may_read(var: &str, tag: &str) -> String {
    format!(
        "{{ {} }} or {{ derivation (source: {var}, derived: $mc{tag}); {} }};
  ",
        visible_to_actor(var, &format!("mo{tag}")),
        visible_to_actor(&format!("$mc{tag}"), &format!("mc{tag}"))
    )
}

/// Reads each of `ids` that names an observation `actor` may read, with its owner, its run
/// and the beliefs citing it that `actor` can see. The summary it returns is the stored one.
pub(crate) fn receipts_read(actor: &ActorId, ids: &[MemId]) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $o isa observation, has concept-id $oc; $oc == $id;
match
  {}$o has call-extension $extension, has call-function $function, has call-outcome $outcome,
      has args-digest $args, has result-digest $result, has result-size $size,
      has call-summary $summary, has created-at $at;
  $own isa ownership, links (owned: $o, owner: $ag); $ag has agent-id $owner;
  source-link (memory: $o, origin: $run); $run isa doc-run, has run-id $rid;
fetch {{
  \"id\": $oc, \"extension\": $extension, \"function\": $function, \"outcome\": $outcome,
  \"args\": $args, \"result\": $result, \"size\": $size, \"summary\": $summary,
  \"at\": $at, \"owner\": $owner, \"run\": $rid,
  \"cited_by\": [
    match derivation (source: $o, derived: $c); $c has concept-id $cc;
      {}fetch {{ \"id\": $cc }};
  ]
}};",
            may_read("$o", "o"),
            visible_to_actor("$c", "c")
        ),
    )
}

/// Reads the `id` of each observation `actor` owns, of run `run_id` when given and below
/// `cursor` when given, newest first, at most `limit`.
pub(crate) fn page_read(
    actor: &ActorId,
    run_id: Option<&str>,
    cursor: Option<&str>,
    limit: usize,
) -> Read {
    let mut params = Params::default().string("aid", actor.as_str());
    let mut filters = String::new();
    if let Some(run_id) = run_id {
        params = params.string("run", run_id);
        filters.push_str(
            "source-link (memory: $o, origin: $r); $r isa doc-run, has run-id == $run;\n  ",
        );
    }
    if let Some(cursor) = cursor {
        params = params.string("cursor", cursor);
        filters.push_str("$id < $cursor;\n  ");
    }
    // `limit` is a validated integer; TypeQL takes it inline, not as a parameter.
    params.read(&format!(
        "match
  $o isa observation, has concept-id $id;
  $own isa ownership, links (owned: $o, owner: $ag); $ag has agent-id == $aid;
  {filters}sort $id desc;
limit {limit};
fetch {{ \"id\": $id }};"
    ))
}
