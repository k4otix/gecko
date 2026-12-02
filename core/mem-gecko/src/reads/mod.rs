//! Read-only belief views answered as one actor: the belief list, the belief card,
//! provenance and the blast-radius preview.
//!
//! Every view runs against one [`GraphReader`] (the runtime passes a reader over one
//! read transaction, so a view sees one snapshot), writes nothing, and never shows
//! the actor a belief `visible-to` would hide.

use gecko_extension_api::{
    ActorId, BeliefState, DateTime, EpistemicError, GraphReader, Visibility,
};
use serde_json::Value;

use crate::tql::Params;
use crate::writer::{dt_field, required_str};

mod list;

pub use list::{BeliefPage, BeliefQuery, BeliefRow, belief_list};

type Result<T> = std::result::Result<T, EpistemicError>;

/// Who a view answers as, at what time, over which reader.
pub struct ReadScope<'a> {
    pub graph: &'a dyn GraphReader,
    pub actor: &'a ActorId,
    pub now: DateTime,
}

impl<'a> ReadScope<'a> {
    /// A scope answering as `actor` at `now` over `graph`.
    pub fn new(graph: &'a dyn GraphReader, actor: &'a ActorId, now: DateTime) -> Self {
        ReadScope { graph, actor, now }
    }

    /// Parameters with the actor id bound as `$aid`, which every visibility clause reads.
    fn params(&self) -> Params {
        let mut p = Params::new();
        p.s("aid", self.actor.0.clone());
        p
    }
}

/// Runs `body` once per id in `ids`, binding each as `$id` (and the scope's time as
/// `$now` when `with_now`), and returns the documents keyed by their `"id"` field.
async fn per_id(
    scope: &ReadScope<'_>,
    ids: &[String],
    with_now: bool,
    body: &str,
) -> Result<std::collections::HashMap<String, Vec<Value>>> {
    let mut p = Params::new();
    p.s("id", String::new());
    if with_now {
        p.dt("now", scope.now);
    }
    let (query, vars, _) = p.read(body);
    let rows: Vec<Vec<_>> = ids
        .iter()
        .map(|id| {
            let mut row = vec![gecko_extension_api::GraphValue::String(id.clone())];
            if with_now {
                row.push(gecko_extension_api::GraphValue::Datetime(scope.now));
            }
            row
        })
        .collect();
    let docs = scope.graph.read_rows(&query, &vars, &rows).await?;
    let mut out: std::collections::HashMap<String, Vec<Value>> = std::collections::HashMap::new();
    for d in docs {
        out.entry(required_str(&d, "id")?).or_default().push(d);
    }
    Ok(out)
}

/// The required field `k` of `d` parsed as a belief state.
fn state_of(d: &Value, k: &str) -> Result<BeliefState> {
    let s = required_str(d, k)?;
    BeliefState::from_str(&s)
        .ok_or_else(|| EpistemicError::Storage(format!("unknown belief-state `{s}`")))
}

/// The optional field `k` of `d` parsed by `parse`, refusing a value it does not know.
fn opt_parsed<T>(d: &Value, k: &str, parse: fn(&str) -> Option<T>) -> Result<Option<T>> {
    match d.get(k).and_then(Value::as_str) {
        Some(s) => parse(s)
            .map(Some)
            .ok_or_else(|| EpistemicError::Storage(format!("unknown `{k}` value `{s}`"))),
        None => Ok(None),
    }
}

/// The strings under `field` in each object of the list `d[k]`.
fn sub_strings(d: &Value, k: &str, field: &str) -> Vec<String> {
    d.get(k)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.get(field).and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The datetimes under `field` in each object of the list `d[k]`.
fn sub_datetimes(d: &Value, k: &str, field: &str) -> Vec<DateTime> {
    d.get(k)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|i| dt_field(i, field)).collect())
        .unwrap_or_default()
}

/// The widest visibility among an item's ownerships; none recorded is private.
fn widest_visibility(values: &[String]) -> Result<Visibility> {
    let mut widest = Visibility::Private;
    for v in values {
        let parsed = Visibility::from_str(v)
            .ok_or_else(|| EpistemicError::Storage(format!("unknown visibility `{v}`")))?;
        widest = match (widest, parsed) {
            (_, Visibility::Shared) | (Visibility::Shared, _) => Visibility::Shared,
            (_, Visibility::Team) | (Visibility::Team, _) => Visibility::Team,
            _ => Visibility::Private,
        };
    }
    Ok(widest)
}
