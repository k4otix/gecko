//! Recall: the beliefs it ranks, the ones among them that answer, and the record of what it
//! returned.

use std::collections::BTreeSet;

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{
    ActorId, BitemporalPoint, DateTime, GraphValue, GraphWrite, MemId, RunContext,
};

use super::reads::rows::contested;
use super::reads::{by_method, held, holds, retracted_by_person, with_edge};
use super::{Params, Read, run, visible_to_actor};
use crate::embed::Embedding;

/// How far below its threshold a search looks, so that neither the four decimals of the
/// query's text nor the rounding of a cosine loses a belief that the threshold admits.
const SLACK: f64 = 0.001;

/// `threshold` less [`SLACK`], rounded down to the decimals a query writes it with.
fn slack_below(threshold: f64) -> String {
    format!("{:.4}", ((threshold - SLACK) * 1e4).floor() / 1e4)
}

/// Reads the `id` and cosine `similarity` to `query` of every belief embedded by the same model
/// whose similarity is at least a floor [`SLACK`] or a little more below `threshold`, in no
/// order, whoever can see it. Some can be short of `threshold`, which is for the caller to apply.
///
/// A stage of its own binds each belief before the search, which then computes the similarity
/// of that belief's vector. Searched for directly, the index answers with only some of the
/// matches when there are many, and does not say so. The cost is one comparison for each
/// embedded belief.
pub(crate) fn similar_read(query: &Embedding, threshold: f64) -> Read {
    let floor = slack_below(threshold);
    Params::default()
        .vector("query", query.vector.clone())
        .string("model", query.model.as_str())
        .read(&format!(
            "match
  $b isa belief, has embedding-model $m; $m == $model;
match
  $b has belief-embedding $v;
  let $v, $s in cosine_similarity_search(belief-embedding, $query, {floor});
match
  $b has concept-id $id;
fetch {{ \"id\": $id, \"similarity\": $s }};"
        ))
}

/// Reads what [`similar_read`] does of the beliefs created after `since`, however dissimilar.
pub(crate) fn similar_since_read(query: &Embedding, since: DateTime) -> Read {
    let floor = slack_below(-1.0);
    Params::default()
        .vector("query", query.vector.clone())
        .string("model", query.model.as_str())
        .datetime("since", since)
        .read(&format!(
            "match
  $c isa created-at; $c > $since;
match
  $b isa belief, has $c, has embedding-model $m; $m == $model;
match
  $b has belief-embedding $v;
  let $v, $s in cosine_similarity_search(belief-embedding, $query, {floor});
match
  $b has concept-id $id;
fetch {{ \"id\": $id, \"similarity\": $s }};"
        ))
}

/// Reads what [`similar_read`] does of those of the beliefs `ids` that the model of `query`
/// embedded, however dissimilar.
pub(crate) fn similar_among_read<'a>(
    query: &Embedding,
    ids: impl IntoIterator<Item = &'a MemId>,
) -> Read {
    let floor = slack_below(-1.0);
    Params::default()
        .vector("query", query.vector.clone())
        .string("model", query.model.as_str())
        .read_each(
            "id",
            ids.into_iter().map(|id| id.0.clone()),
            &format!(
                "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  $b has embedding-model $m, has belief-embedding $v; $m == $model;
  let $v, $s in cosine_similarity_search(belief-embedding, $query, {floor});
fetch {{ \"id\": $bc, \"similarity\": $s }};"
            ),
        )
}

/// Reads the `id` of every belief that `actor` cannot see: another's private one.
///
/// It starts from the private items, so that a scan of all beliefs need not ask each who can
/// see it.
pub(crate) fn hidden_read(actor: &ActorId) -> Read {
    Params::default().string("aid", actor.as_str()).read(
        "match
  $o isa ownership, has visibility \"private\", links (owned: $b, owner: $a);
  $a has agent-id $i; $i != $aid;
  $b isa belief, has concept-id $id;
fetch { \"id\": $id };",
    )
}

/// Reads the `id`, `text`, `created`, `confidence` and `from` of every belief that holds at
/// `at`, by all that is recorded now, whoever can see it.
pub(crate) fn holding_read(at: DateTime) -> Read {
    Params::default().datetime("t", at).read(&format!(
        "match
  $b isa belief, has concept-id $id, has title $text, has created-at $created,
     has valid-from $from;
  {}fetch {{
  \"id\": $id, \"text\": $text, \"created\": $created, \"confidence\": $b.confidence,
  \"from\": $from
}};",
        holds("$b", "b")
    ))
}

/// Reads the `id`, `created`, `confidence` and `from` of every belief.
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
pub(crate) fn passing_read<'a>(
    filter: &Filter<'_>,
    ids: impl IntoIterator<Item = &'a MemId>,
) -> Read {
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
    for (i, relation) in filter.outside.iter().enumerate() {
        clauses.push_str(&format!(
            "not {{ $o{i} isa! {relation}, links ($b); }};\n  "
        ));
    }
    if filter.uncontested {
        let contested = contested("$b", recorded_at.is_some());
        clauses.push_str(&format!("not {{ {contested} }};\n  "));
    }
    params.read_each(
        "id",
        ids.into_iter().map(|id| id.0.clone()),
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

/// Records `event`, a recall by the run of `ctx` that came about by `method` and returned
/// `returned`, at least one belief, each with its similarity if it has one.
pub(crate) fn retrieval_ops(
    ctx: &RunContext,
    event: &MemId,
    method: &str,
    returned: &[(&MemId, Option<f64>)],
) -> Vec<GraphWrite> {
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

    let (mut scored, mut unscored) = (Vec::new(), Vec::new());
    for (id, similarity) in returned {
        let row = vec![
            GraphValue::from(event.as_str()),
            GraphValue::from(id.as_str()),
        ];
        match similarity {
            Some(similarity) => {
                scored.push([row, vec![GraphValue::Double(*similarity)]].concat());
            }
            None => unscored.push(row),
        }
    }
    let surfaced = |params: Params, score: &str, rows: Vec<Vec<GraphValue>>| {
        let op = params.write(&format!(
            "match
  $r isa retrieval-event, has concept-id == $event;
  $b isa belief, has concept-id $bc; $bc == $id;
insert surfaced (surfacer: $r, item: $b){score};"
        ));
        (!rows.is_empty()).then(|| GraphWrite { rows, ..op }.expecting(1))
    };
    let ids = || Params::default().string("event", "").string("id", "");
    let mut ops = vec![recorded];
    ops.extend(surfaced(
        ids().double("score", 0.0),
        ", has similarity-score == $score",
        scored,
    ));
    ops.extend(surfaced(ids(), "", unscored));
    ops
}
