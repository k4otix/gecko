//! The relations of extensions that beliefs play a role in, and what the schema says of the
//! types they link. A label is part of a query's text, so every one put into a query here
//! has passed [`is_schema_label`](gecko_extension_api::is_schema_label).

use gecko_extension_api::{ActorId, MemId};

use crate::tql::{Params, Read, visible_to_actor};

/// Reads, for each of the beliefs `ids`, every player of every relation instance it plays a
/// role in, the ledger's own relations included, by exact type.
pub(crate) fn instances_read(ids: &[MemId]) -> Read {
    Params::default().read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        "match
  $b isa belief, has concept-id $bc; $bc == $id;
  $rel links ($brole: $b); $rel isa! $rt;
  $rel links ($role: $p); $p isa! $pt;
  let $rtl = label($rt); let $brl = label($brole);
  let $rl = label($role); let $ptl = label($pt);
fetch {
  \"id\": $bc, \"rel\": iid($rel), \"belief\": iid($b), \"player\": iid($p),
  \"relation\": $rtl, \"belief_role\": $brl, \"role\": $rl, \"type\": $ptl,
  \"attrs\": { $rel.* }
};",
    )
}

/// One kind of player to read: those of `role`, of the exact type `ty`, in the instances of
/// `relation` where the belief plays `belief_role`.
pub(crate) struct Players<'a> {
    pub(crate) relation: &'a str,
    pub(crate) belief_role: &'a str,
    pub(crate) role: &'a str,
    pub(crate) ty: &'a str,
    /// The attributes to fetch, each of which `ty` owns.
    pub(crate) fields: &'a [&'a str],
    /// Whether `ty` is a memory item, which `actor` may not be allowed to see.
    pub(crate) memory_item: bool,
}

/// Reads the `players` around each of the beliefs `ids` that `actor` can see. Each field
/// comes as a list, since a type may own several values of it.
pub(crate) fn players_read<'a>(
    actor: &ActorId,
    ids: impl IntoIterator<Item = &'a MemId>,
    players: &Players<'_>,
) -> Read {
    let Players {
        relation,
        belief_role,
        role,
        ty,
        fields,
        memory_item,
    } = players;
    let visible = if *memory_item {
        visible_to_actor("$p", "p")
    } else {
        String::new()
    };
    let fields: String = fields
        .iter()
        .map(|field| format!(", \"{field}\": [ $p.{field} ]"))
        .collect();
    let params = if *memory_item {
        Params::default().string("aid", actor.as_str())
    } else {
        Params::default()
    };
    params.read_each(
        "id",
        ids.into_iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  $rel isa! {relation}, links ({belief_role}: $b);
  $rel links ({role}: $p); $p isa! {ty};
  {visible}fetch {{ \"id\": $bc, \"rel\": iid($rel), \"belief\": iid($b), \"player\": iid($p){fields} }};"
        ),
    )
}

/// Reads every type with each attribute it owns. Asking what one type owns is a type error
/// when it owns nothing.
pub(crate) fn owned_attributes_read() -> Read {
    Params::default().read(
        "match $t owns $a; let $tl = label($t); let $al = label($a);
fetch { \"type\": $tl, \"attribute\": $al };",
    )
}

/// Reads the label of each memory-item type. Asking whether an unrelated type is one is a
/// type error.
pub(crate) fn memory_types_read() -> Read {
    Params::default().read(
        "match $m label memory-item; $t sub $m; let $label = label($t);
fetch { \"type\": $label };",
    )
}
