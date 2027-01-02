//! Items: which ones an actor can see, and how each kind is written.

use gecko_extension_api::ledger::{Audience, CallOutcome};
use gecko_extension_api::{
    ActorId, DateTime, GraphValue, GraphWrite, MemId, PendingObservation, RunContext,
};

use super::{Params, Read, run, visible_to_actor};
use crate::draft::{NewBelief, Window};
use crate::items::Kind;

/// The match clause requiring `var` to be an item of `kind`. It names the types themselves:
/// their common supertype also has subtypes that play fewer roles, and a query that links
/// `var` would be refused for those.
pub(crate) fn is_a(var: &str, kind: Kind) -> String {
    let types: Vec<String> = kind
        .types
        .iter()
        .map(|label| format!("{{ {var} isa {label}; }}"))
        .collect();
    format!("{};", types.join(" or "))
}

/// Reads the `id` of each of `ids` that names an item of `kind` visible to `actor`.
pub(crate) fn visible_read(actor: &ActorId, kind: Kind, ids: &[MemId]) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $x has concept-id $xc; $xc == $id;
  {}
  {}fetch {{ \"id\": $xc }};",
            is_a("$x", kind),
            visible_to_actor("$x", "x")
        ),
    )
}

/// Reads the `id` of each of `ids` that names an observation of a call that succeeded.
pub(crate) fn succeeded_read(ids: &[MemId]) -> Read {
    Params::default()
        .string("ok", CallOutcome::Ok.as_str())
        .read_each(
            "id",
            ids.iter().map(|id| id.0.clone()),
            "match
  $x isa observation, has concept-id $xc, has call-outcome == $ok; $xc == $id;
fetch { \"id\": $xc };",
        )
}

/// Writes an episode the caller reports.
pub(crate) fn episode_op(
    ctx: &RunContext,
    id: &MemId,
    text: &str,
    event_time: DateTime,
    visibility: Audience,
) -> GraphWrite {
    run::params(ctx)
        .string("vis", visibility.as_str())
        .string("id", id.as_str())
        .string("text", text)
        .datetime("event", event_time)
        .stamp("now")
        .write(&format!(
            "{}insert
  $x isa episode, has concept-id == $id, has title == $text, has event-time == $event,
      has created-at == $now;{}",
            run::MATCH,
            run::PROVENANCE
        ))
        .expecting(1)
}

/// Writes an observation the run of `ctx` holds. Its title is the call it records.
pub(crate) fn observation_op(ctx: &RunContext, observation: &PendingObservation) -> GraphWrite {
    let call = &observation.draft;
    run::params(ctx)
        .string("vis", Audience::Private.as_str())
        .string("id", observation.id.as_str())
        .string("text", format!("{}:{}", call.extension, call.function))
        .datetime("event", observation.event_time)
        .stamp("now")
        .string("ext", call.extension.as_str())
        .string("func", call.function.as_str())
        .string("outcome", call.outcome.as_str())
        .string("args", call.args_digest.as_str())
        .string("result", call.result_digest.as_str())
        // No result is larger than the largest `i64`.
        .integer("size", i64::try_from(call.result_size).unwrap_or(i64::MAX))
        .string("summary", call.summary.to_string())
        .write(&format!(
            "{}insert
  $x isa observation, has concept-id == $id, has title == $text, has event-time == $event,
      has created-at == $now, has call-extension == $ext, has call-function == $func,
      has call-outcome == $outcome, has args-digest == $args, has result-digest == $result,
      has result-size == $size, has call-summary == $summary;{}",
            run::MATCH,
            run::PROVENANCE
        ))
        .expecting(1)
}

/// Writes a belief with its owner, its run and its embedding pair.
pub(crate) fn belief_op(ctx: &RunContext, belief: &NewBelief<'_>) -> GraphWrite {
    let draft = &belief.checked.draft;
    let Window { from, to } = belief.window;
    let mut params = run::params(ctx)
        .string("vis", belief.visibility.as_str())
        .string("id", belief.id.as_str())
        .string("text", draft.text.as_str())
        .string("method", belief.support.method.as_str())
        .datetime("from", from)
        .stamp("now");
    let mut optional = String::new();
    if let Some(to) = to {
        params = params.datetime("to", to);
        optional.push_str(", has valid-to == $to");
    }
    if let Some(confidence) = draft.confidence {
        params = params.double("confidence", confidence);
        optional.push_str(", has confidence == $confidence");
    }
    if let Some(embedding) = belief.embedding {
        params = params
            .vector("embedding", embedding.vector.clone())
            .string("model", embedding.model.as_str());
        optional.push_str(", has belief-embedding == $embedding, has embedding-model == $model");
    }
    params
        .write(&format!(
            "{}insert
  $x isa belief, has concept-id == $id, has title == $text, has method == $method,
      has valid-from == $from, has created-at == $now{optional};{}",
            run::MATCH,
            run::PROVENANCE
        ))
        .expecting(1)
}

/// Writes the derivation of belief `id` from `evidence`, creating the relation with the first
/// source and linking any remaining sources in a second batched op.
pub(crate) fn derivation_ops(id: &MemId, evidence: &[MemId]) -> Vec<GraphWrite> {
    let Some((first, rest)) = evidence.split_first() else {
        return Vec::new();
    };
    let support = is_a("$s", Kind::SUPPORT);
    let create = Params::default()
        .string("id", id.as_str())
        .string("e", first.as_str())
        .write(&format!(
            "match
  $x isa belief, has concept-id == $id;
match
  $s has concept-id == $e; {support}
insert derivation (derived: $x, source: $s);"
        ))
        .expecting(1);
    if rest.is_empty() {
        return vec![create];
    }
    let rows: Vec<Vec<GraphValue>> = rest
        .iter()
        .map(|source| {
            vec![
                GraphValue::from(id.as_str()),
                GraphValue::from(source.as_str()),
            ]
        })
        .collect();
    let op = Params::default()
        .string("id", "")
        .string("e", "")
        .write(&format!(
            "match
  $x isa belief, has concept-id == $id;
  $d isa derivation, links (derived: $x);
match
  $s has concept-id == $e; {support}
insert $d links (source: $s);"
        ));
    let extend = GraphWrite { rows, ..op }.expecting(1);
    vec![create, extend]
}

/// Links belief `id` to `retrieval`, a recall that returned something it cites.
pub(crate) fn informs_op(id: &MemId, retrieval: &MemId) -> GraphWrite {
    Params::default()
        .string("id", id.as_str())
        .string("retrieval", retrieval.as_str())
        .write(
            "match
  $x isa belief, has concept-id == $id;
  $r isa retrieval-event, has concept-id == $retrieval;
insert informs-synthesis (retrieval: $r, synthesized: $x);",
        )
        .expecting(1)
}
