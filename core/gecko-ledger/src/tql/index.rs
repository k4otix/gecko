//! The embedding pairs a rebuild restores and prunes. A belief should have one while it holds
//! or may hold later.

use gecko_extension_api::{DateTime, GraphWrite, MemId};

use super::reads::not_over;
use super::{Params, Read};
use crate::embed::Embedding;

/// Binds the batch's write stamp, which the store asks of every batch beside the head. No
/// rule of a rebuild goes by it.
const STAMPED: &str = "let $written = $stamp;\n  ";

/// The match clause requiring that belief `$b` neither holds at `$t` nor will.
fn over() -> String {
    format!("not {{ $b isa belief; {} }};", not_over("$b", "b"))
}

/// Reads, in one document, how many beliefs a rebuild at `now` would give a pair (`missing`),
/// give one of `model` in place of another's (`mismatched`), or take theirs from (`stale`).
pub(crate) fn status_read(model: &str, now: DateTime) -> Read {
    let current = not_over("$b", "b");
    Params::default()
        .datetime("t", now)
        .string("model", model)
        .read_with(
            &format!(
                "with fun missing($t: datetime) -> integer:
  match $b isa belief; not {{ $b has belief-embedding $v; }};
  {current}return count($b);
with fun mismatched($t: datetime, $model: string) -> integer:
  match $b isa belief, has embedding-model $m; $m != $model;
  {current}return count($b);
with fun stale($t: datetime) -> integer:
  match $b isa belief, has belief-embedding $v;
  {}
  return count($b);
",
                over()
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
        not_over("$b", "b")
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
            over()
        ))
}

/// Gives belief `id` the pair `embedding`, in place of the one it has, if any, unless it is
/// over at `now`, by what is recorded when the batch commits.
pub(crate) fn embed_op(id: &MemId, embedding: &Embedding, now: DateTime) -> GraphWrite {
    Params::default()
        .string("id", id.as_str())
        .vector("embedding", embedding.vector.clone())
        .string("model", embedding.model.as_str())
        .datetime("t", now)
        .stamp("stamp")
        .write(&format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
  {STAMPED}{}update $b has belief-embedding == $embedding, has embedding-model == $model;",
            not_over("$b", "b")
        ))
}

/// Takes the pair of belief `id`, if it has one and is over at `now`, by what is recorded
/// when the batch commits.
pub(crate) fn prune_op(id: &MemId, now: DateTime) -> GraphWrite {
    Params::default()
        .string("id", id.as_str())
        .datetime("t", now)
        .stamp("stamp")
        .write(&format!(
            "match
  $b isa belief, has concept-id $bc, has belief-embedding $v, has embedding-model $m; $bc == $id;
  {STAMPED}{}
delete has $v of $b; has $m of $b;",
            over()
        ))
}
