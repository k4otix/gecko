//! The page of the belief list.

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{ActorId, BeliefState, BitemporalPoint, DateTime};

use super::rows::contested;
use super::{by_method, held, holds, in_force, with_edge};
use crate::reads::{BeliefQuery, Cited};
use crate::tql::{Params, Read, visible_to_actor};

/// Reads the ids of at most `limit` beliefs that `actor` can see, that came about by one of
/// `methods` and that match `query`, the greatest id first. `methods` stands for the tier
/// filters of `query`.
pub(crate) fn page_read(
    actor: &ActorId,
    now: DateTime,
    query: &BeliefQuery,
    methods: &[Method],
    limit: usize,
) -> Read {
    let tautologically_visible =
        query.visibility == Some(Audience::Team) || query.owner.as_ref() == Some(actor);
    let visible = if tautologically_visible {
        String::new()
    } else {
        visible_to_actor("$b", "b")
    };
    let needs_aid = !tautologically_visible
        || query.contested.is_some()
        || query.edge_kind.is_some()
        || query.cites.is_some();
    let mut params = if needs_aid {
        Params::default().string("aid", actor.as_str())
    } else {
        Params::default()
    };
    let mut clauses = String::new();
    if query.as_of.is_some() || query.known_at.is_some() {
        let point = BitemporalPoint::resolve(query.as_of, query.known_at, now);
        params = params.datetime("t", point.valid_at());
        clauses.push_str(&match point.recorded_at() {
            Some(c) => {
                params = params.datetime("c", c);
                held("$b", "b")
            }
            None => holds("$b", "b"),
        });
    }
    let (mut params, by_method) = by_method(params, methods);
    clauses.push_str(&by_method);
    if let Some(state) = query.state {
        clauses.push_str(&in_state(state));
    }
    if let Some(owner) = &query.owner {
        params = params.string("owner", owner.as_str());
        clauses.push_str(
            "$fo isa ownership, links (owned: $b, owner: $fa); $fa has agent-id == $owner;\n  ",
        );
    }
    if let Some(visibility) = query.visibility {
        params = params.string("visibility", visibility.as_str());
        clauses
            .push_str("$fv isa ownership, links (owned: $b), has visibility == $visibility;\n  ");
    }
    if let Some(wanted) = query.contested {
        let contested = contested("$b", query.known_at.is_some());
        clauses.push_str(&if wanted {
            contested
        } else {
            format!("not {{ {contested} }};\n  ")
        });
    }
    if let Some(kind) = &query.edge_kind {
        let (with_kind, with_edge) = with_edge(params, kind);
        params = with_kind;
        clauses.push_str(&with_edge);
    }
    if let Some(cursor) = &query.cursor {
        params = params.string("cursor", cursor);
        clauses.push_str("$bc < $cursor;\n  ");
    }
    let citing = query.cites.map(|cited| citing(cited, &params));
    params.read(&format!(
        "{}match
  $b isa belief, has concept-id $bc;
  {clauses}{visible}sort $bc desc; limit {limit};
fetch {{ \"id\": $bc }};",
        citing.unwrap_or_default()
    ))
}

/// The match clause requiring belief `$b` to be in `state` (SPEC 2.4).
fn in_state(state: BeliefState) -> String {
    let ending = format!("$se isa ending, links (ended: $b); {}", in_force("$se"));
    let replaced = "$se links (successor: $ss);";
    match state {
        BeliefState::Asserted => format!("not {{ {ending} }};\n  "),
        BeliefState::Superseded => format!("not {{ not {{ {ending} {replaced} }}; }};\n  "),
        BeliefState::Retracted => {
            format!("not {{ not {{ {ending} not {{ {replaced} }}; }}; }};\n  ")
        }
    }
}

/// The stages that find each belief `$b` that cites an item of kind `cited` which the actor in
/// parameter `$aid` can see, once however many it cites. They start from the items: asked of
/// each belief, an observation that thousands cite is looked at from every one of them.
fn citing(cited: Cited, params: &Params) -> String {
    let kind = match cited {
        // An observation is a subtype.
        Cited::Episode => "$ci isa! episode;",
    };
    format!(
        "match\n  {kind} {}  derivation (derived: $b, source: $ci);\n{}",
        visible_to_actor("$ci", "ci"),
        params.distinct("$b")
    )
}

/// Reads one document if `kind` is a relation that a belief can play a role in, and none if not.
pub(crate) fn edge_kind_read(kind: &str) -> Read {
    Params::default().string("kind", kind).read(
        "match
  relation $t, relates $r; belief plays $r;
  let $label = label($t); $label == $kind;
limit 1;
fetch { \"kind\": $label };",
    )
}
