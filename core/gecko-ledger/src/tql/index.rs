//! The embedding pairs a rebuild restores and prunes. A belief should have one while it holds
//! or may hold later, and when a person retracted it, so that who says it again can be told.

use gecko_extension_api::{DateTime, GraphValue, GraphWrite, MemId};

use super::reads::{not_over, retracted_by_person};
use super::{Params, Read};
use crate::embed::{DIM, Embedding};

/// Binds the batch's write stamp, which the store asks of every batch beside the head. No
/// rule of a rebuild goes by it.
const STAMPED: &str = "let $written = $stamp;\n  ";

/// The match clause requiring that belief `$b` should have a pair at `$t`. At most one of its
/// branches matches: a belief that a person retracted is over at every time.
fn wanted() -> String {
    format!(
        "{{ $b isa belief; {} }} or {{ $b isa belief; {} }};
  ",
        not_over("$b", "b"),
        retracted_by_person("$b")
    )
}

/// The match clause requiring that belief `$b` should have no pair at `$t`.
fn unwanted() -> String {
    format!(
        "not {{ $b isa belief; {} }};
  not {{ $b isa belief; {} }};",
        not_over("$b", "b"),
        retracted_by_person("$b")
    )
}

/// Reads, in one document, how many beliefs a rebuild at `now` would give a pair (`missing`),
/// give one of `model` in place of another's (`mismatched`), or take theirs from (`stale`).
pub(crate) fn status_read(model: &str, now: DateTime) -> Read {
    let wanted = wanted();
    Params::default()
        .datetime("t", now)
        .string("model", model)
        .read_with(
            &format!(
                "with fun missing($t: datetime) -> integer:
  match $b isa belief; not {{ $b has belief-embedding $v; }};
  {wanted}return count($b);
with fun mismatched($t: datetime, $model: string) -> integer:
  match $b isa belief, has embedding-model $m; $m != $model;
  {wanted}return count($b);
with fun stale($t: datetime) -> integer:
  match $b isa belief, has belief-embedding $v;
  {}
  return count($b);
",
                unwanted()
            ),
            "match let $one = 1;
fetch { \"missing\": missing($t), \"mismatched\": mismatched($t, $model), \"stale\": stale($t) };",
        )
}

/// Reads the `id` and `text` of the next `limit` beliefs behind `after`, by id, that should
/// have a pair at `now`: all of them, or, given a `model`, those without a pair of that model.
pub(crate) fn candidates_read(
    model: Option<&str>,
    now: DateTime,
    after: &str,
    limit: usize,
) -> Read {
    let mut params = Params::default().datetime("t", now).string("after", after);
    let mut lacking = "";
    if let Some(model) = model {
        params = params.string("model", model);
        lacking = "not { $b has belief-embedding $v, has embedding-model $m; $m == $model; };\n  ";
    }
    params.read(&format!(
        "match
  $b isa belief, has concept-id $id, has title $text; $id > $after;
  {lacking}{}sort $id asc; limit {limit};
fetch {{ \"id\": $id, \"text\": $text }};",
        wanted()
    ))
}

/// Reads the `id` of the next `limit` beliefs behind `after`, by id, that have a pair at `now`
/// and should have none.
pub(crate) fn stale_read(now: DateTime, after: &str, limit: usize) -> Read {
    Params::default()
        .datetime("t", now)
        .string("after", after)
        .read(&format!(
            "match
  $b isa belief, has concept-id $id, has belief-embedding $v; $id > $after;
  {}
sort $id asc; limit {limit};
fetch {{ \"id\": $id }};",
            unwanted()
        ))
}

/// Gives each belief in `batch` its embedding pair, in place of the one it has, if any, if it
/// should have one at `now`, by what is recorded when the batch commits.
pub(crate) fn embed_op(batch: Vec<(MemId, Embedding)>, now: DateTime) -> GraphWrite {
    let dim = batch.first().map_or(DIM, |(_, e)| e.vector.len());
    let op = Params::default()
        .string("id", "")
        .vector("embedding", vec![0.0; dim])
        .string("model", "")
        .datetime("t", now)
        .stamp("stamp")
        .write(&format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  {STAMPED}{}update $b has belief-embedding == $embedding, has embedding-model == $model;",
            wanted()
        ));
    let rows = batch
        .into_iter()
        .map(|(id, embedding)| {
            vec![
                GraphValue::String(id.0),
                GraphValue::Vector(embedding.vector),
                GraphValue::String(embedding.model),
                GraphValue::Datetime(now),
                GraphValue::WriteStamp,
            ]
        })
        .collect();
    GraphWrite { rows, ..op }
}

/// Takes the pair of each belief in `ids`, if it has one and should have none at `now`, by what
/// is recorded when the batch commits.
pub(crate) fn prune_op(ids: &[MemId], now: DateTime) -> GraphWrite {
    let op = Params::default()
        .string("id", "")
        .datetime("t", now)
        .stamp("stamp")
        .write(&format!(
            "match
  $b isa belief, has concept-id $bc, has belief-embedding $v, has embedding-model $m; $bc == $id;
  {STAMPED}{}
delete has $v of $b; has $m of $b;",
            unwanted()
        ));
    let rows = ids
        .iter()
        .map(|id| {
            vec![
                GraphValue::String(id.0.clone()),
                GraphValue::Datetime(now),
                GraphValue::WriteStamp,
            ]
        })
        .collect();
    GraphWrite { rows, ..op }
}
