//! What holds, what held, and what depends on a belief (SPEC 5.1 to 5.4), and below it the
//! queries of the views.

use gecko_extension_api::ledger::clauses;
pub(crate) use gecko_extension_api::ledger::clauses::in_force;
use gecko_extension_api::ledger::{ActorClass, Method};
use gecko_extension_api::{ActorId, DateTime, MemId};

use super::{Params, Read, visible_to_actor};

pub(crate) mod anomalies;
pub(crate) mod card;
pub(crate) mod diff;
pub(crate) mod domain_edges;
pub(crate) mod linked;
pub(crate) mod list;
pub(crate) mod observations;
pub(crate) mod provenance;
pub(crate) mod recalls;
pub(crate) mod rows;
pub(crate) mod runs;
pub(crate) mod timeline;
pub(crate) mod watermark;

/// [`clauses::in_force_at`] the recorded time in parameter `$c`.
pub(crate) fn in_force_at(var: &str, tag: &str) -> String {
    clauses::in_force_at(var, tag, "c")
}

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

/// `params`, with the match clause requiring belief `$b` to have come about by one of
/// `methods`; no clause when these are all there are.
pub(crate) fn by_method(mut params: Params, methods: &[Method]) -> (Params, String) {
    let excluded: Vec<Method> = Method::ALL
        .into_iter()
        .filter(|method| !methods.contains(method))
        .collect();
    if excluded.is_empty() {
        return (params, String::new());
    }
    if let [only] = excluded.as_slice() {
        params = params.string("method0", only.as_str());
        return (params, "not { $b has method == $method0; };\n  ".to_owned());
    }
    if let [only] = methods {
        params = params.string("method0", only.as_str());
        return (params, "$b has method == $method0;\n  ".to_owned());
    }
    let mut branches = Vec::new();
    for (i, method) in methods.iter().enumerate() {
        params = params.string(&format!("method{i}"), method.as_str());
        branches.push(format!("{{ $method == $method{i}; }}"));
    }
    let clause = format!("$b has method $method; {};\n  ", branches.join(" or "));
    (params, clause)
}

/// `params`, with the match clause requiring belief `$b` to have an edge of relation `kind`
/// that links no item hidden from the actor in parameter `$aid`.
pub(crate) fn with_edge(params: Params, kind: &str) -> (Params, String) {
    let clause = format!(
        "not {{ not {{
    $k isa! $kt, links ($b); let $kl = label($kt); $kl == $kind;
    {} }}; }};
  ",
        shows_every_item("$k", "k")
    );
    (params.string("kind", kind), clause)
}

/// The match clause binding `$e` to the ending in force by which a person, in run `$run`, ended
/// belief `var` as never having held. One that only rewords the claim does not count.
pub(crate) fn retracted_by_person(var: &str) -> String {
    format!(
        "$e isa ending, links (ended: {var}, run: $run); {}
  not {{ $e has effective-at $dated; }}; not {{ $e has same-claim true; }};
  $run has actor-class \"{}\";
  ",
        in_force("$e"),
        ActorClass::Human.as_str()
    )
}

/// [`clauses::holds`] at the world time in parameter `$t`.
pub(crate) fn holds(var: &str, tag: &str) -> String {
    clauses::holds(var, tag, "t")
}

/// [`clauses::not_over`] at the world time in parameter `$t`.
pub(crate) fn not_over(var: &str, tag: &str) -> String {
    clauses::not_over(var, tag, "t")
}

/// [`clauses::held`] at the world time in parameter `$t`, by what was recorded up to `$c`.
pub(crate) fn held(var: &str, tag: &str) -> String {
    clauses::held(var, tag, "t", "c")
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
    believed_read(params, &holds("$b", "b"))
}

/// Reads the beliefs `actor` can see that held at `t`, by what was recorded up to `c`.
pub(crate) fn believed_as_of_read(actor: &ActorId, t: DateTime, c: DateTime) -> Read {
    let params = Params::default()
        .string("aid", actor.as_str())
        .datetime("t", t)
        .datetime("c", c);
    believed_read(params, &held("$b", "b"))
}

/// Reads, for each of the beliefs `roots`, the `id` of each belief in its blast radius that
/// `actor` can see and that holds at `t`, with the `root`, which is itself left out.
pub(crate) fn blast_radii_read(actor: &ActorId, roots: &[MemId], t: DateTime) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .datetime("t", t)
        .read_each(
            "root",
            roots.iter().map(|id| id.0.clone()),
            &format!(
                "match
  $r isa belief, has concept-id $rc; $rc == $root;
match
  let $b, $depends in blast-walk($r); $depends == true;
  $b has concept-id $id; $id != $rc;
  {}{}fetch {{ \"root\": $rc, \"id\": $id }};",
                holds("$b", "b"),
                visible_to_actor("$b", "b")
            ),
        )
}
