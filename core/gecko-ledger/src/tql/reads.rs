//! What holds, what held, and what depends on a belief (SPEC 5.1 to 5.4), and below it the
//! queries of the views.

use gecko_extension_api::ledger::Method;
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

/// The match clause requiring edge `var` to be in force, by all that is recorded now.
pub(crate) fn in_force(var: &str) -> String {
    format!("not {{ withdrawal (withdrawn: {var}); }};")
}

/// The match clause requiring edge `var` to be in force at the recorded time in parameter
/// `$c`. Each use in one query needs its own `tag`.
pub(crate) fn in_force_at(var: &str, tag: &str) -> String {
    format!(
        "{var} has created-at $fe{tag}; $fe{tag} <= $c;
    not {{ $fw{tag} isa withdrawal, links (withdrawn: {var}), has created-at $fd{tag};
          $fd{tag} <= $c; }};"
    )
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
    if methods.len() == Method::ALL.len() {
        return (params, String::new());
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

/// The match clause requiring belief `var` to hold at the world time in parameter `$t`, by
/// all that is recorded now. Each use in one query needs its own `tag`.
///
/// It does not look at when the belief was recorded: a run's own time can be earlier than
/// the stamps of its writes, which it must still see.
pub(crate) fn holds(var: &str, tag: &str) -> String {
    format!(
        "{var} has valid-from $hf{tag}; $hf{tag} <= $t;
  {}",
        not_over(var, tag)
    )
}

/// The match clause requiring that belief `var` holds at the world time in parameter `$t` or
/// may hold later: [`holds`] without its start.
pub(crate) fn not_over(var: &str, tag: &str) -> String {
    format!(
        "not {{ {var} has valid-to $ht{tag}; $ht{tag} <= $t; }};
  not {{ $he{tag} isa ending, links (ended: {var});
        not {{ withdrawal (withdrawn: $he{tag}); }};
        not {{ $he{tag} has effective-at $hx{tag}; $t < $hx{tag}; }}; }};
  "
    )
}

/// The match clause requiring that belief `var` held at the world time in parameter `$t`, by
/// what was recorded up to `$c`. Each use in one query needs its own `tag`.
///
/// Every cut but the first is negated, and the two relations are matched by role alone,
/// because a scan of all beliefs is a third cheaper that way. It means the same: each
/// attribute cut is present exactly once, and each role belongs to one relation
/// ([`crate::reserved_role`]).
pub(crate) fn held(var: &str, tag: &str) -> String {
    format!(
        "{var} has created-at $hb{tag}; $hb{tag} <= $c;
  not {{ {var} has valid-from $hf{tag}; $hf{tag} > $t; }};
  not {{ {var} has valid-to $ht{tag}; $ht{tag} <= $t; }};
  not {{ $he{tag} links (ended: {var});
        not {{ $he{tag} has created-at $hc{tag}; $hc{tag} > $c; }};
        not {{ $hw{tag} links (withdrawn: $he{tag});
              not {{ $hw{tag} has created-at $hd{tag}; $hd{tag} > $c; }}; }};
        not {{ $he{tag} has effective-at $hx{tag}; $t < $hx{tag}; }}; }};
  "
    )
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
