//! Reads of a run-ledger database, and the writes of an import, one row an op.

use gecko_extension_api::{DateTime, GraphValue, GraphWrite};

use super::{Params, Read};
use crate::plan::{
    Belief, Contradiction, Derivation, Edge, Ending, Episode, Item, Origin, RestsOn, Run,
};
use crate::{Player, Relation};

/// Reads the `stamp` of the head; no document when there is none.
pub(crate) fn head_read() -> Read {
    Params::default().read("match $h isa ledger-head, has last-stamp $l;\nfetch { \"stamp\": $l };")
}

/// Reads one document unless the ledger has no item, agent or run.
pub(crate) fn any_row_read() -> Read {
    Params::default().read(
        "match { $x isa memory-item; } or { $x isa agent; } or { $x isa doc-run; };
limit 1;
fetch { \"iid\": iid($x) };",
    )
}

/// Reads the `iid` of each node that `player` names.
pub(crate) fn player_read(player: &Player) -> Read {
    let Player { kind, key, id, .. } = player;
    Params::default().value("k", id.clone()).read(&format!(
        "match $x isa {kind}, has {key} == $k;\nfetch {{ \"iid\": iid($x) }};"
    ))
}

/// Moves the head from exactly `from` to `to`.
pub(crate) fn head_op(from: DateTime, to: DateTime) -> GraphWrite {
    Params::default()
        .datetime("from", from)
        .datetime("to", to)
        .write(
            "match $h isa ledger-head, has last-stamp $l; $l == $from;
update $h has last-stamp == $to;",
        )
}

pub(crate) fn agent_op(id: &str) -> GraphWrite {
    Params::default()
        .string("id", id)
        .write("insert $a isa agent, has agent-id == $id;")
}

pub(crate) fn run_op(run: &Run) -> GraphWrite {
    let mut params = Params::default()
        .string("id", &run.id)
        .string("actor", &run.actor)
        .string("class", run.class.as_str())
        .string("kind", &run.kind);
    let mut optional = String::new();
    if let Some(at) = run.event_time {
        params = params.datetime("event", at);
        optional.push_str(", has event-time == $event");
    }
    if let Some(concept) = &run.concept {
        params = params.string("concept", concept);
        optional.push_str(", has run-concept == $concept");
    }
    params.write(&format!(
        "insert $r isa doc-run, has run-id == $id, has run-actor == $actor,
    has actor-class == $class, has run-kind == $kind{optional};"
    ))
}

pub(crate) fn tool_op(run: &str, tool: &str) -> GraphWrite {
    Params::default()
        .string("run", run)
        .string("tool", tool)
        .write("match $r isa doc-run, has run-id == $run;\ninsert $r has run-tool == $tool;")
}

pub(crate) fn episode_op(episode: &Episode) -> GraphWrite {
    Params::default()
        .string("id", &episode.item.id)
        .string("text", &episode.text)
        .datetime("event", episode.event_time)
        .datetime("created", episode.item.created)
        .write(
            "insert $x isa episode, has concept-id == $id, has title == $text,
    has event-time == $event, has created-at == $created;",
        )
}

pub(crate) fn belief_op(belief: &Belief) -> GraphWrite {
    let mut params = Params::default()
        .string("id", &belief.item.id)
        .string("text", &belief.text)
        .string("method", belief.method.as_str())
        .datetime("from", belief.from)
        .datetime("created", belief.item.created);
    let mut optional = String::new();
    if let Some(to) = belief.to {
        params = params.datetime("to", to);
        optional.push_str(", has valid-to == $to");
    }
    if let Some(confidence) = belief.confidence {
        params = params.value("confidence", GraphValue::Double(confidence));
        optional.push_str(", has confidence == $confidence");
    }
    params.write(&format!(
        "insert $x isa belief, has concept-id == $id, has title == $text,
    has method == $method, has valid-from == $from, has created-at == $created{optional};"
    ))
}

pub(crate) fn owner_op(item: &Item) -> GraphWrite {
    Params::default()
        .string("id", &item.id)
        .string("owner", &item.owner)
        .string("visibility", item.audience.as_str())
        .write(
            "match $x isa memory-item, has concept-id == $id; $a isa agent, has agent-id == $owner;
insert ownership (owned: $x, owner: $a), has visibility == $visibility;",
        )
}

pub(crate) fn origin_op(item: &Item, origin: &Origin) -> GraphWrite {
    let mut params = Params::default().string("id", &item.id);
    let mut linked = Linked::default();
    for player in &origin.players {
        params = linked.add(params, player);
    }
    let mut kind = "";
    if let Some(origin_kind) = &origin.kind {
        params = params.string("kind", origin_kind);
        kind = ", has origin-kind == $kind";
    }
    let Linked { matches, roles, .. } = linked;
    params.write(&format!(
        "match $x isa memory-item, has concept-id == $id;{matches}
insert source-link (memory: $x{roles}){kind};"
    ))
}

pub(crate) fn derivation_op(derivation: &Derivation) -> GraphWrite {
    let mut params = Params::default().string("id", &derivation.derived);
    let (mut matches, mut roles) = (String::new(), String::new());
    for (i, source) in derivation.sources.iter().enumerate() {
        params = params.string(&format!("s{i}"), source);
        matches.push_str(&support(&format!("$x{i}"), &format!("$s{i}")));
        roles.push_str(&format!(", source: $x{i}"));
    }
    params.write(&format!(
        "match $b isa belief, has concept-id == $id;{matches}
insert derivation (derived: $b{roles});"
    ))
}

/// Matches `var`, a belief or an episode, by its id in the parameter `id`. An anomaly has an
/// id too but plays neither role, so the types have to be named.
fn support(var: &str, id: &str) -> String {
    format!(
        "\n  {var} has concept-id == {id}; {{ {var} isa belief; }} or {{ {var} isa episode; }};"
    )
}

fn edge(edge: &Edge) -> Params {
    Params::default()
        .string("edge", &edge.id)
        .string("run", &edge.run)
        .datetime("created", edge.created)
}

pub(crate) fn ending_op(ending: &Ending) -> GraphWrite {
    let mut params = edge(&ending.edge).string("ended", &ending.ended);
    let (mut matches, mut successor, mut optional) = (String::new(), "", String::new());
    if let Some(id) = &ending.successor {
        params = params.string("successor", id);
        matches.push_str("\n  $s isa belief, has concept-id == $successor;");
        successor = ", successor: $s";
    }
    if let Some(at) = ending.effective_at {
        params = params.datetime("effective", at);
        optional.push_str(", has effective-at == $effective");
    }
    if ending.same_claim {
        optional.push_str(", has same-claim true");
    }
    if let Some(reason) = &ending.reason {
        params = params.string("reason", reason);
        optional.push_str(", has reason == $reason");
    }
    params.write(&format!(
        "match $r isa doc-run, has run-id == $run; $b isa belief, has concept-id == $ended;{matches}
insert ending (ended: $b{successor}, run: $r), has edge-id == $edge,
    has created-at == $created{optional};"
    ))
}

pub(crate) fn rests_on_op(rests_on: &RestsOn) -> GraphWrite {
    edge(&rests_on.edge)
        .string("resting", &rests_on.resting)
        .string("assumption", &rests_on.assumption)
        .write(&format!(
            "match $r isa doc-run, has run-id == $run; $b isa belief, has concept-id == $resting;{}
insert rests-on (resting: $b, assumption: $a, run: $r), has edge-id == $edge,
    has created-at == $created;",
            support("$a", "$assumption")
        ))
}

/// Writes an anomaly with its contradiction.
pub(crate) fn contradiction_op(contradiction: &Contradiction) -> GraphWrite {
    let mut params = edge(&contradiction.edge).string("id", &contradiction.item.id);
    let (mut matches, mut roles) = (String::new(), String::new());
    for (i, claim) in contradiction.claims.iter().enumerate() {
        params = params.string(&format!("c{i}"), claim);
        matches.push_str(&format!("\n  $b{i} isa belief, has concept-id == $c{i};"));
        roles.push_str(&format!(", claim: $b{i}"));
    }
    params.write(&format!(
        "match $r isa doc-run, has run-id == $run;{matches}
insert $x isa anomaly, has concept-id == $id, has created-at == $created;
  contradiction (hub: $x, run: $r{roles}), has edge-id == $edge, has created-at == $created;"
    ))
}

/// Writes an extension's edge as the old database had it.
pub(crate) fn extension_edge_op(relation: &Relation) -> GraphWrite {
    let mut params = Params::default();
    let mut linked = Linked::default();
    for player in &relation.players {
        params = linked.add(params, player);
    }
    let mut owned = String::new();
    let values = relation
        .attrs
        .iter()
        .flat_map(|(label, values)| values.iter().map(move |value| (label, value)));
    for (i, (label, value)) in values.enumerate() {
        params = params.value(&format!("a{i}"), value.clone());
        owned.push_str(&format!(", has {label} == $a{i}"));
    }
    let Linked { matches, roles, .. } = linked;
    params.write(&format!(
        "match{matches}
insert {} ({}){owned};",
        relation.kind,
        roles.trim_start_matches(", ")
    ))
}

/// The players of a relation to write: their matches and their roles.
#[derive(Default)]
struct Linked {
    matches: String,
    roles: String,
    n: usize,
}

impl Linked {
    fn add(&mut self, params: Params, player: &Player) -> Params {
        let i = self.n;
        self.n += 1;
        self.matches.push_str(&format!(
            "\n  $p{i} isa {}, has {} == $k{i};",
            player.kind, player.key
        ));
        self.roles.push_str(&format!(", {}: $p{i}", player.role));
        params.value(&format!("k{i}"), player.id.clone())
    }
}

/// Reads each belief with what decides who believes it and when: its owner, visibility,
/// window, stamp and endings, withdrawn ones included.
pub(crate) fn beliefs_read() -> Read {
    Params::default().read(
        "match
  $b isa belief, has concept-id $id, has created-at $created, has valid-from $from;
  $o isa ownership, links (owned: $b, owner: $a), has visibility $visibility;
  $a isa agent, has agent-id $owner;
fetch {
  \"id\": $id, \"owner\": $owner, \"visibility\": $visibility, \"created\": $created,
  \"from\": $from, \"to\": $b.valid-to,
  \"endings\": [
    match $e isa ending, links (ended: $b), has created-at $at;
    fetch {
      \"at\": $at, \"effective\": $e.effective-at,
      \"withdrawn\": [
        match $w isa withdrawal, links (withdrawn: $e);
        fetch { \"at\": $w.created-at };
      ]
    };
  ]
};",
    )
}
