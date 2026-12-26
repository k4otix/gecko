//! The anomaly queue.

use std::collections::BTreeSet;

use gecko_extension_api::{ActorId, DateTime, MemId};

use super::{held, holds, in_force, in_force_at, shows_every_item};
use crate::reads::{AnomalyQuery, AnomalyStatus};
use crate::tql::{Params, Read, visible_to_actor};

/// The match clause requiring that the actor in parameter `$aid` can see two claims of
/// contradiction `edge`, for each of which the clause that `each` makes of its variable and
/// a tag holds as well. It yields one row however many claims there are. Each use in one
/// query needs its own `tag`.
///
/// One `links` never binds one player to two of its variables, so the two are distinct.
pub(crate) fn sees_two_claims(
    edge: &str,
    tag: &str,
    each: impl Fn(&str, &str) -> String,
) -> String {
    let claim = |name: &str| {
        let (var, tag) = (format!("${name}{tag}"), format!("{name}{tag}"));
        visible_to_actor(&var, &tag) + &each(&var, &tag)
    };
    format!(
        "not {{ not {{ {edge} links (claim: $ca{tag}, claim: $cb{tag});
    {}{} }}; }};
  ",
        claim("ca"),
        claim("cb")
    )
}

/// The clauses that decide the status of contradiction `$k`, now or, when `dated`, as
/// recorded up to `$c`. Those that look at whether a claim holds need `$t`: the present, or
/// the same instant as `$c`.
struct Clauses {
    in_force: String,
    /// At least two visible claims hold.
    conflicting: String,
}

impl Clauses {
    fn new(dated: bool) -> Self {
        Self {
            in_force: if dated {
                in_force_at("$k", "k")
            } else {
                in_force("$k")
            },
            conflicting: sees_two_claims("$k", "h", if dated { held } else { holds }),
        }
    }

    /// The match clause requiring `status` (SPEC 5.7).
    fn status(&self, status: AnomalyStatus) -> String {
        let Self {
            in_force,
            conflicting,
        } = self;
        match status {
            AnomalyStatus::Dismissed => format!("not {{ {in_force} }};\n  "),
            AnomalyStatus::Active => format!("{in_force}\n  {conflicting}"),
            AnomalyStatus::Resolved => format!("{in_force}\n  not {{ {conflicting} }};\n  "),
        }
    }
}

/// The parameters that [`Clauses`] read.
fn instants(params: Params, now: DateTime, known_at: Option<DateTime>) -> Params {
    match known_at {
        Some(c) => params.datetime("t", c).datetime("c", c),
        None => params.datetime("t", now),
    }
}

/// Reads the ids of at most `limit` anomalies that match `query` and of which `actor` can
/// see two claims, the greatest id first. One is left out when a claim carries an edge whose
/// relation is in `out_of_scope` and whose every item, the claim included, `actor` can see.
pub(crate) fn page_read(
    actor: &ActorId,
    now: DateTime,
    query: &AnomalyQuery,
    out_of_scope: &BTreeSet<String>,
    limit: usize,
) -> Read {
    let dated = query.known_at.is_some();
    let mut params = instants(
        Params::default().string("aid", actor.as_str()),
        now,
        query.known_at,
    );
    let mut clauses = String::new();
    if let Some(cursor) = &query.cursor {
        params = params.string("cursor", cursor);
        clauses.push_str("$xc < $cursor;\n  ");
    }
    if dated {
        clauses.push_str("$k has created-at $ka; $ka <= $c;\n  ");
    }
    if let Some(status) = query.status {
        clauses.push_str(&Clauses::new(dated).status(status));
    }
    if !out_of_scope.is_empty() {
        let mut branches = Vec::new();
        for (i, label) in out_of_scope.iter().enumerate() {
            params = params.string(&format!("label{i}"), label);
            branches.push(format!("{{ $ol == $label{i}; }}"));
        }
        clauses.push_str(&format!(
            "not {{
    $k links (claim: $o);
    $oe links ($o); $oe isa! $ot; let $ol = label($ot); {};
    {} }};
  ",
            branches.join(" or "),
            shows_every_item("$oe", "o")
        ));
    }
    params.read(&format!(
        "match
  $x isa anomaly, has concept-id $xc;
  $k isa contradiction, links (hub: $x);
  {clauses}{}sort $xc desc; limit {limit};
fetch {{ \"id\": $xc }};",
        sees_two_claims("$k", "s", |_, _| String::new())
    ))
}

/// Reads each of the anomalies `ids`: its contradiction, who can see it given, with the
/// claims `actor` can see, and what decides its status now or as recorded up to `known_at`.
pub(crate) fn anomalies_read(
    actor: &ActorId,
    now: DateTime,
    ids: &[MemId],
    known_at: Option<DateTime>,
) -> Read {
    let Clauses {
        in_force,
        conflicting,
    } = Clauses::new(known_at.is_some());
    let params = Params::default().string("aid", actor.as_str());
    instants(params, now, known_at).read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $x isa anomaly, has concept-id $xc; $xc == $id;
match
  $k isa contradiction, links (hub: $x, run: $run), has edge-id $edge, has created-at $at;
  $run has run-id $rid;
fetch {{
  \"id\": $xc, \"edge\": $edge, \"at\": $at, \"run\": $rid,
  \"claims\": [
    match $k links (claim: $b); $b has concept-id $bc;
    {}fetch {{ \"id\": $bc }};
  ],
  \"in_force\": [ match $k has created-at $ia; {in_force} fetch {{ \"at\": $ia }}; ],
  \"conflicting\": [ match $k has created-at $ja; {conflicting} fetch {{ \"at\": $ja }}; ]
}};",
            visible_to_actor("$b", "b")
        ),
    )
}
