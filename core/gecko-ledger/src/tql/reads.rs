//! What holds, what held, and what depends on a belief (SPEC 5.1 to 5.4).

use gecko_extension_api::{ActorId, DateTime, MemId};

use super::{Params, Read, visible_to_actor};

/// The match clause requiring belief `var` to hold at the world time in parameter `$t`, by
/// all that is recorded now. Each use in one query needs its own `tag`.
///
/// It does not look at when the belief was recorded: a run's own time can be earlier than
/// the stamps of its writes, which it must still see.
pub(crate) fn holds(var: &str, tag: &str) -> String {
    format!(
        "{var} has valid-from $hf{tag}; $hf{tag} <= $t;
  not {{ {var} has valid-to $ht{tag}; $ht{tag} <= $t; }};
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

/// Reads the `id` of each belief in the blast radius of belief `root`, itself left out, that
/// `actor` can see and that holds at `t`, sorted.
pub(crate) fn blast_radius_read(actor: &ActorId, root: &MemId, t: DateTime) -> Read {
    Params::default()
        .string("aid", actor.as_str())
        .string("root", root.as_str())
        .datetime("t", t)
        .read(&format!(
            "match
  $r isa belief, has concept-id == $root;
  let $b, $depends in blast-walk($r); $depends == true;
  $b has concept-id $id; $id != $root;
  {}{}sort $id asc;
fetch {{ \"id\": $id }};",
            holds("$b", "b"),
            visible_to_actor("$b", "b")
        ))
}
