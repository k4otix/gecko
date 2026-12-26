//! Reads of a database of the mem-gecko schema. They name as few of its types as they can, so
//! that whatever the memory layer holds is found.

use gecko_extension_api::{DateTime, GraphValue};

use super::{Params, Read};

/// The attribute no export holds: it is derived from a belief's text.
const EMBEDDING: &str = "belief-embedding";

/// The entity types that make up the memory layer, each with its key. Subtypes are included.
pub(crate) const ENTITIES: [(&str, &str); 3] = [
    ("memory-item", "concept-id"),
    ("agent", "agent-id"),
    ("doc-run", "run-id"),
];

/// Reads the `id` and exact `kind` of each `ty`, whose key is `key`.
pub(crate) fn entities_read(ty: &str, key: &str) -> Read {
    Params::default().read(&format!(
        "match $x isa {ty}, has {key} $k; $x isa! $t; let $tl = label($t);
fetch {{ \"id\": $k, \"kind\": $tl }};"
    ))
}

/// Reads each attribute of each `ty` but its key and embedding, with the `id` of its owner.
pub(crate) fn entity_attributes_read(ty: &str, key: &str) -> Read {
    Params::default()
        .string("key", key)
        .string("embedding", EMBEDDING)
        .read(&format!(
            "match $x isa {ty}, has {key} $k; $x has $a; $a isa! $at; let $al = label($at);
  $al != $key; $al != $embedding;
fetch {{ \"id\": $k, \"label\": $al, \"value\": $a }};"
        ))
}

/// Matches as `$r` each relation that links a memory item, once.
const RELATIONS: &str = "match $m isa memory-item; $r links ($m);
select $r; distinct;
match ";

/// Reads the `iid` and exact `kind` of each relation that links a memory item.
pub(crate) fn relations_read() -> Read {
    Params::default().read(&format!(
        "{RELATIONS}$r isa! $t; let $tl = label($t);
fetch {{ \"iid\": iid($r), \"kind\": $tl }};"
    ))
}

/// Reads each attribute of each of those relations.
pub(crate) fn relation_attributes_read() -> Read {
    Params::default().read(&format!(
        "{RELATIONS}$r has $a; $a isa! $at; let $al = label($at);
fetch {{ \"iid\": iid($r), \"label\": $al, \"value\": $a }};"
    ))
}

/// Reads each player of each of those relations.
pub(crate) fn players_read() -> Read {
    Params::default().read(&format!(
        "{RELATIONS}$r links ($role: $p); $p isa! $t; let $rl = label($role); let $tl = label($t);
fetch {{ \"iid\": iid($r), \"role\": $rl, \"player\": iid($p), \"kind\": $tl }};"
    ))
}

/// Reads the value each player of those relations has of each attribute in `labels`. The
/// labels are compared as values: naming one that no player can own would be a type error.
pub(crate) fn player_keys_read<'a>(labels: impl Iterator<Item = &'a String>) -> Read {
    let read = Params::default().string("key", "").read(
        "match $m isa memory-item; $r links ($m);
select $r, $key; distinct;
match $r links ($p); $p has $a; $a isa! $at; let $al = label($at); $al == $key;
select $p, $al, $a; distinct;
fetch { \"player\": iid($p), \"label\": $al, \"value\": $a };",
    );
    Read {
        rows: labels
            .map(|label| vec![GraphValue::String(label.clone())])
            .collect(),
        ..read
    }
}

/// Reads the `id` of each belief that `actor` can see and that is believed at world time
/// `t`, or, given `c`, was believed at `t` by what was recorded up to `c`. The rules are the
/// database's own functions.
pub(crate) fn believed_read(actor: &str, t: DateTime, c: Option<DateTime>) -> Read {
    let mut params = Params::default().string("aid", actor).datetime("t", t);
    let mut believed = "believed-at($t)";
    if let Some(c) = c {
        params = params.datetime("c", c);
        believed = "believed-as-of($t, $c)";
    }
    params.read(&format!(
        "match let $b in {believed}; true == visible-to($b, $aid); $b has concept-id $id;
fetch {{ \"id\": $id }};"
    ))
}
