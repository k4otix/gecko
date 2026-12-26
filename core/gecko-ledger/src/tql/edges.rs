//! Extension edges and their scope.
//!
//! The labels of relations, roles, players, keys and attributes are written into these
//! queries, since a query cannot take a label as a parameter. Each comes from a
//! [`BeliefEdgeDecl`] that the registry let through only after checking it against
//! `^[a-z][a-z0-9-]*$`. Values still travel as parameters.

use gecko_extension_api::{
    BeliefEdge, BeliefEdgeDecl, EdgeScope, GraphValue, GraphWrite, MemId, RoleDecl,
};

use super::{Params, Read};

/// The non-belief roles of `decl` with the key `edge` names a player by, in the order
/// declared. `edge` fits `decl`, so each role has one.
pub(crate) fn players<'a>(
    decl: &'a BeliefEdgeDecl,
    edge: &'a BeliefEdge,
) -> impl Iterator<Item = (&'a RoleDecl, &'a GraphValue)> {
    decl.roles.iter().filter_map(|role| {
        let (_, key) = edge.players.iter().find(|(name, _)| name == role.role)?;
        Some((role, key))
    })
}

/// The name of the player at `index`, as a parameter and as a field of [`players_read`].
pub(crate) fn player_name(index: usize) -> String {
    format!("p{index}")
}

/// Reads, in one document, a list of the nodes that each of `players` names.
pub(crate) fn players_read(players: &[(&RoleDecl, &GraphValue)]) -> Read {
    let mut params = Params::default();
    let mut fields = Vec::new();
    for (i, (role, key)) in players.iter().enumerate() {
        let name = player_name(i);
        params = params.value(&name, (*key).clone());
        fields.push(format!(
            "\"{name}\": [ match $x isa {}, has {} $k; $k == ${name}; fetch {{ \"key\": $k }}; ]",
            role.player, role.key
        ));
    }
    params.read(&format!(
        "match let $one = 1;\nfetch {{ {} }};",
        fields.join(",\n  ")
    ))
}

/// Writes `edge`, which fits `decl`, from `belief` to its players.
pub(crate) fn edge_op(decl: &BeliefEdgeDecl, belief: &MemId, edge: &BeliefEdge) -> GraphWrite {
    let mut params = Params::default().string("belief", belief.as_str());
    let mut matches = String::from("$b isa belief, has concept-id == $belief;");
    let mut linked = format!("{}: $b", decl.belief_role);
    for (i, (role, key)) in players(decl, edge).enumerate() {
        let name = player_name(i);
        params = params.value(&name, key.clone());
        matches.push_str(&format!(
            "\n  $x{i} isa {}, has {} $k{i}; $k{i} == ${name};",
            role.player, role.key
        ));
        linked.push_str(&format!(", {}: $x{i}", role.role));
    }
    let mut owned = String::new();
    for (i, (attr, value)) in edge.attrs.iter().enumerate() {
        params = params.value(&format!("a{i}"), value.clone());
        owned.push_str(&format!(", has {attr} == $a{i}"));
    }
    params
        .write(&format!(
            "match
  {matches}
insert {} ({linked}){owned};",
            decl.relation
        ))
        .expecting(1)
}

/// Reads one document for each edge of `decl` that `belief` has.
pub(crate) fn edges_read(decl: &BeliefEdgeDecl, belief: &MemId) -> Read {
    Params::default()
        .string("belief", belief.as_str())
        .read(&format!(
            "match
  $b isa belief, has concept-id $id; $id == $belief;
  $e isa! {}, links ({}: $b);
fetch {{ \"belief\": $id }};",
            decl.relation, decl.belief_role
        ))
}

/// Gives `successor` a copy of each edge of `decl` that `old` has, one row for each, with
/// the players and attributes that are declared. The players are those of the edge itself, so
/// one whose key has changed is kept.
pub(crate) fn copy_op(decl: &BeliefEdgeDecl, old: &MemId, successor: &MemId) -> GraphWrite {
    let mut players = String::new();
    for (i, role) in decl.roles.iter().enumerate() {
        players.push_str(&format!(", {}: $x{i}", role.role));
    }
    let (mut read, mut written) = (String::new(), String::new());
    for (i, attr) in decl.owned_attrs.iter().map(|a| a.attr).enumerate() {
        read.push_str(&format!("\n  try {{ $e has {attr} $a{i}; }};"));
        written.push_str(&format!("\n  try {{ $c has $a{i}; }};"));
    }
    let (relation, belief_role) = (decl.relation, decl.belief_role);
    Params::default()
        .string("old", old.as_str())
        .string("successor", successor.as_str())
        .write(&format!(
            "match
  $b isa belief, has concept-id == $old;
  $s isa belief, has concept-id == $successor;
  $e isa! {relation}, links ({belief_role}: $b{players});{read}
insert
  $c isa {relation}, links ({belief_role}: $s{players});{written}"
        ))
}

/// What the database schema must hold for `decl`, each condition in words and with a read
/// that returns a document when it holds. A read that names a label the schema lacks fails
/// instead.
///
/// No type query can ask whether an attribute is a key, so only its ownership is checked;
/// that a key names one player is checked for each edge.
pub(crate) fn schema_reads(decl: &BeliefEdgeDecl) -> Vec<(String, Read)> {
    let relation = decl.relation;
    let check = |condition: String, pattern: String, var: &str| {
        let query = format!("match {pattern} let $l = label({var});\nfetch {{ \"label\": $l }};");
        (condition, Params::default().read(&query))
    };
    let plays = |player: &str, role: &str| {
        check(
            format!("`{player}` to play `{relation}:{role}`"),
            format!("$t label {player}; $t plays {relation}:{role};"),
            "$t",
        )
    };
    let owns = |owner: &str, attr: &str| {
        check(
            format!("`{owner}` to own `{attr}`"),
            format!("$t label {owner}; $t owns {attr};"),
            "$t",
        )
    };
    let mut checks = vec![plays("belief", decl.belief_role)];
    for role in decl.roles {
        let player = role.player;
        checks.push(plays(player, role.role));
        checks.push(owns(player, role.key));
        checks.push(check(
            format!("no memory item to be a `{player}`"),
            format!("$m label memory-item; not {{ $s sub $m; $s sub {player}; }};"),
            "$m",
        ));
    }
    checks.extend(
        decl.owned_attrs
            .iter()
            .map(|attr| owns(relation, attr.attr)),
    );
    checks
}

/// Reads the scope of every kind of edge that has one stored.
pub(crate) fn scopes_read() -> Read {
    Params::default().read(
        "match $s isa edge-scope, has edge-relation $r, has in-recall $a, has in-anomaly-queue $q;
fetch { \"relation\": $r, \"recall\": $a, \"queue\": $q };",
    )
}

/// Stores `scope` for edges of `relation`, in place of the one stored, if any.
pub(crate) fn scope_op(relation: &str, scope: EdgeScope) -> GraphWrite {
    Params::default()
        .string("relation", relation)
        .value("recall", GraphValue::Boolean(scope.recall))
        .value("queue", GraphValue::Boolean(scope.anomaly_queue))
        .write(
            "put $s isa edge-scope, has edge-relation == $relation;
update $s has in-recall == $recall, has in-anomaly-queue == $queue;",
        )
        .expecting(1)
}
