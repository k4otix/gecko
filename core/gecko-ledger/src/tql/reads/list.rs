//! The page of the belief list.

use gecko_extension_api::ledger::Method;
use gecko_extension_api::ledger::clauses::{held, holds, in_force};
use gecko_extension_api::{ActorId, BeliefState, BitemporalPoint, DateTime};

use super::rows::contested;
use super::shows_every_item;
use crate::reads::BeliefQuery;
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
    let mut params = Params::default().string("aid", actor.as_str());
    let mut clauses = String::new();
    if query.as_of.is_some() || query.known_at.is_some() {
        let point = BitemporalPoint::resolve(query.as_of, query.known_at, now);
        params = params.datetime("t", point.valid_at());
        clauses.push_str(&match point.recorded_at() {
            Some(c) => {
                params = params.datetime("c", c);
                held("$b", "b", "t", "c")
            }
            None => holds("$b", "b", "t"),
        });
    }
    if methods.len() < Method::ALL.len() {
        let branches: Vec<String> = methods
            .iter()
            .enumerate()
            .map(|(i, _)| format!("{{ $method == $method{i}; }}"))
            .collect();
        for (i, method) in methods.iter().enumerate() {
            params = params.string(&format!("method{i}"), method.as_str());
        }
        clauses.push_str(&format!(
            "$b has method $method; {};\n  ",
            branches.join(" or ")
        ));
    }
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
        params = params.string("kind", kind);
        clauses.push_str(&format!(
            "not {{ not {{
    $k isa! $kt, links ($b); let $kl = label($kt); $kl == $kind;
    {} }}; }};
  ",
            shows_every_item("$k", "k")
        ));
    }
    if let Some(cursor) = &query.cursor {
        params = params.string("cursor", cursor);
        clauses.push_str("$bc < $cursor;\n  ");
    }
    params.read(&format!(
        "match
  $b isa belief, has concept-id $bc;
  {clauses}{}sort $bc desc; limit {limit};
fetch {{ \"id\": $bc }};",
        visible_to_actor("$b", "b")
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
