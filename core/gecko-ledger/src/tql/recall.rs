//! Recall: the beliefs it ranks, the ones among them that answer, and the record of what it
//! returned.

use std::collections::BTreeSet;

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{
    ActorId, BitemporalPoint, Chunk, GraphValue, GraphWrite, MemId, RunContext,
};

use super::reads::rows::contested;
use super::reads::{by_method, held, holds, retracted_by_person, with_edge};
use super::{Params, Read, run, visible_to_actor};
use crate::embed::Embedding;

/// How far below its threshold a search looks, so that neither the four decimals of the
/// query's text nor the rounding of a cosine loses a belief that the threshold admits.
const SLACK: f64 = 0.001;

/// Reads the `id`, `created`, `confidence`, `from` and cosine `similarity` to `query` of every
/// belief embedded by the same model whose similarity is at least a floor [`SLACK`] or a little
/// more below `threshold`, or of the `nearest` most similar of them, in no order. Some can be
/// short of `threshold`, which is for the caller to apply.
///
/// A stage of its own binds each belief before the search, which then computes the similarity
/// of that belief's vector. Searched for directly, the index answers with only some of the
/// matches when there are many, and does not say so. The cost is one comparison for each
/// embedded belief.
pub(crate) fn similar_read(query: &Embedding, threshold: f64, nearest: Option<usize>) -> Read {
    let cut = nearest.map_or_else(String::new, |n| format!("sort $s desc; limit {n};\n"));
    // Rounded down, to the decimals it is written with.
    let floor = ((threshold - SLACK) * 1e4).floor() / 1e4;
    Params::default()
        .vector("query", query.vector.clone())
        .string("model", query.model.as_str())
        .read(&format!(
            "match
  $b isa belief, has embedding-model $m; $m == $model;
match
  $b has belief-embedding $v;
  let $v, $s in cosine_similarity_search(belief-embedding, $query, {floor:.4});
{cut}match
  $b has concept-id $id, has created-at $created, has valid-from $from;
fetch {{
  \"id\": $id, \"created\": $created, \"confidence\": $b.confidence, \"from\": $from,
  \"similarity\": $s
}};"
        ))
}

/// Reads what [`similar_read`] does of every belief, without a similarity.
pub(crate) fn every_read() -> Read {
    Params::default().read(
        "match
  $b isa belief, has concept-id $id, has created-at $created, has valid-from $from;
fetch { \"id\": $id, \"created\": $created, \"confidence\": $b.confidence, \"from\": $from };",
    )
}

/// Reads those of the beliefs `ids` that a person retracted and `actor` can see, each with its
/// text and its ending. A hidden successor is missing from the ending.
pub(crate) fn retracted_read<'a>(
    actor: &ActorId,
    ids: impl IntoIterator<Item = &'a MemId>,
) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.into_iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc, has title $text; $bc == $id;
  {}$e has edge-id $edge, has created-at $at; $run has run-actor $ender;
  {}fetch {{
  \"id\": $bc, \"text\": $text, \"edge\": $edge, \"at\": $at, \"ender\": $ender,
  \"reason\": $e.reason,
  \"successor\": [
    match $e links (successor: $s); $s has concept-id $sc;
    {}fetch {{ \"id\": $sc }};
  ]
}};",
            retracted_by_person("$b"),
            visible_to_actor("$b", "b"),
            visible_to_actor("$s", "next")
        ),
    )
}

/// What a belief must be to answer.
pub(crate) struct Filter<'a> {
    /// Visible to this actor.
    pub(crate) actor: &'a ActorId,
    /// Holding at this time.
    pub(crate) at: BitemporalPoint,
    /// Come about by one of these.
    pub(crate) methods: &'a [Method],
    /// With an edge of this relation.
    pub(crate) edge_kind: Option<&'a str>,
    /// With an edge of none of these.
    pub(crate) outside: &'a BTreeSet<String>,
    /// Without a contradiction in force that the actor can see.
    pub(crate) uncontested: bool,
}

/// Reads the `id` and `text` of each of the beliefs `ids` that `filter` lets through.
///
/// The first stage finds the belief alone, as in [`super::reads::rows::rows_read`].
pub(crate) fn passing_read(filter: &Filter<'_>, ids: &[MemId]) -> Read {
    let mut params = Params::default()
        .string("aid", filter.actor.as_str())
        .datetime("t", filter.at.valid_at());
    let recorded_at = filter.at.recorded_at();
    let mut clauses = match recorded_at {
        Some(c) => {
            params = params.datetime("c", c);
            held("$b", "b")
        }
        None => holds("$b", "b"),
    };
    let (mut params, clause) = by_method(params, filter.methods);
    clauses.push_str(&clause);
    if let Some(kind) = filter.edge_kind {
        let (with_kind, clause) = with_edge(params, kind);
        params = with_kind;
        clauses.push_str(&clause);
    }
    if !filter.outside.is_empty() {
        let mut branches = Vec::new();
        for (i, relation) in filter.outside.iter().enumerate() {
            params = params.string(&format!("outside{i}"), relation);
            branches.push(format!("{{ $ol == $outside{i}; }}"));
        }
        clauses.push_str(&format!(
            "not {{ $o isa! $ot, links ($b); let $ol = label($ot); {}; }};\n  ",
            branches.join(" or ")
        ));
    }
    if filter.uncontested {
        let contested = contested("$b", recorded_at.is_some());
        clauses.push_str(&format!("not {{ {contested} }};\n  "));
    }
    params.read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  $b has title $text;
  {clauses}{}fetch {{ \"id\": $bc, \"text\": $text }};",
            visible_to_actor("$b", "b")
        ),
    )
}

/// Records `event`, a recall by the run of `ctx` that returned `returned`, at least one belief.
/// Their scores are kept only when `by_similarity`.
pub(crate) fn retrieval_ops(
    ctx: &RunContext,
    event: &MemId,
    returned: &[Chunk],
    by_similarity: bool,
) -> [GraphWrite; 2] {
    let method = if by_similarity { "semantic" } else { "typed" };
    let recorded = run::params(ctx)
        .string("vis", Audience::Private.as_str())
        .string("id", event.as_str())
        .datetime("event", ctx.occurred_at)
        .stamp("now")
        .string("method", method)
        // At most a page.
        .integer("candidates", returned.len() as i64)
        .write(&format!(
            "{}insert
  $x isa retrieval-event, has concept-id == $id, has event-time == $event,
      has created-at == $now, has retrieval-method == $method,
      has candidate-count == $candidates;{}",
            run::MATCH,
            run::PROVENANCE
        ))
        .expecting(1);

    let score = if by_similarity {
        ", has similarity-score == $score"
    } else {
        ""
    };
    let surfaced = Params::default()
        .string("event", event.as_str())
        .string("id", "")
        .double("score", 0.0)
        .write(&format!(
            "match
  $r isa retrieval-event, has concept-id == $event;
  $b isa belief, has concept-id $bc; $bc == $id;
insert surfaced (surfacer: $r, item: $b){score};"
        ));
    let rows = returned
        .iter()
        .map(|chunk| {
            vec![
                GraphValue::from(event.as_str()),
                GraphValue::from(chunk.id.as_str()),
                GraphValue::Double(f64::from(chunk.score)),
            ]
        })
        .collect();
    [recorded, GraphWrite { rows, ..surfaced }.expecting(1)]
}
