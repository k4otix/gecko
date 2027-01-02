//! Many calls of the ledger's reads in few round trips.
//!
//! A comparison asks thousands of small questions. [`all`] and [`views`] make every call
//! through the crate, against a store that knows no answers: it notes each query a call
//! sends and fails the call. The queries noted go to the database together, one round trip
//! for each distinct text, and the calls are made again until every query they send has its
//! answer. So the crate's own code words each query, checks it and decodes it, and only the
//! transport differs. The comparison with the model repeats some reads without it.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
};
use gecko_ledger::Ledger;
use serde_json::Value;

type Result<T> = std::result::Result<T, EpistemicError>;

/// How many times a call may need the answer to one query before it can word the next.
const ROUNDS: usize = 10;

/// The parameter that tells the rows of a batch apart.
const ROW: &str = "batchrow";

/// The documents of each of `rows`, asked of `store` in one query.
///
/// `query` must be [`batchable`]. The first `fetch` of its text is the outermost.
pub async fn read_each(
    store: &(impl GraphReader + ?Sized),
    query: &str,
    vars: &[String],
    rows: &[Vec<GraphValue>],
) -> Result<Vec<Vec<Value>>> {
    let (given, fetch) = ("given ", "fetch {");
    assert!(batchable(query), "a query that cannot be batched:\n{query}");
    let query = query
        .replacen(given, &format!("given ${ROW}: integer, "), 1)
        .replacen(fetch, &format!("fetch {{ \"{ROW}\": ${ROW}, "), 1)
        // A `select` drops each variable that it does not name.
        .replacen("\nselect $b, ", &format!("\nselect ${ROW}, $b, "), 1);
    let vars: Vec<String> = std::iter::once(ROW.to_string())
        .chain(vars.iter().cloned())
        .collect();
    let numbered: Vec<Vec<GraphValue>> = (0i64..)
        .zip(rows)
        .map(|(i, row)| {
            std::iter::once(GraphValue::Long(i))
                .chain(row.iter().cloned())
                .collect()
        })
        .collect();
    let mut answers = vec![Vec::new(); rows.len()];
    for mut doc in store.read_rows(&query, &vars, &numbered).await? {
        let row = doc
            .as_object_mut()
            .and_then(|fields| fields.remove(ROW))
            .and_then(|row| usize::try_from(row.as_u64()?).ok())
            .expect("each document carries its row");
        answers[row].push(doc);
    }
    Ok(answers)
}

/// Whether [`read_each`] can ask `query` for many rows at once: it declares parameters, and it
/// has no limit, which would count the documents of all rows together.
fn batchable(query: &str) -> bool {
    query.starts_with("given ") && !query.contains("limit ")
}

/// A query text with its variables.
type Question = (String, Vec<String>);

/// A store that answers only what it was told, and notes what else it is asked.
#[derive(Default)]
struct Answers {
    known: Mutex<HashMap<(String, String), Vec<Value>>>,
    asked: Mutex<BTreeMap<Question, BTreeMap<String, Vec<GraphValue>>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no reader panicked")
}

#[async_trait]
impl GraphReader for Answers {
    async fn read(&self, query: &str, vars: &[String], row: &[GraphValue]) -> Result<Vec<Value>> {
        let key = format!("{row:?}");
        if let Some(docs) = locked(&self.known).get(&(query.to_string(), key.clone())) {
            return Ok(docs.clone());
        }
        locked(&self.asked)
            .entry((query.to_string(), vars.to_vec()))
            .or_default()
            .insert(key, row.to_vec());
        Err(EpistemicError::Storage("not asked yet".into()))
    }

    /// Notes every row not known, where the default would stop at the first.
    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>> {
        let mut docs = Ok(Vec::new());
        for row in rows {
            match (self.read(query, vars, row).await, &mut docs) {
                (Ok(more), Ok(docs)) => docs.extend(more),
                (Err(unknown), Ok(_)) => docs = Err(unknown),
                (_, Err(_)) => {}
            }
        }
        docs
    }
}

#[async_trait]
impl GraphSnapshots for Answers {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>> {
        Ok(Box::new(Shared(self)))
    }
}

/// A snapshot of [`Answers`]: nothing writes while a batch runs.
struct Shared<'a>(&'a Answers);

#[async_trait]
impl GraphReader for Shared<'_> {
    async fn read(&self, query: &str, vars: &[String], row: &[GraphValue]) -> Result<Vec<Value>> {
        self.0.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphStore for Answers {
    async fn write(&self, _: &[GraphWrite]) -> Result<Option<DateTime>> {
        unreachable!("a read does not write")
    }

    async fn write_above(&self, _: &[GraphWrite], _: DateTime) -> Result<DateTime> {
        unreachable!("a read does not write")
    }
}

/// What each of `calls` answers when `ask` makes it of a ledger in `store`.
///
/// The outer error is one the database gave the batch.
pub async fn all<C, R>(
    store: &(impl GraphReader + ?Sized),
    calls: &[C],
    ask: impl AsyncFn(&Ledger, &C) -> Result<R>,
) -> Result<Vec<Result<R>>> {
    let answers = Arc::new(Answers::default());
    let ledger = Ledger::new(answers.clone(), None);
    answered(store, &answers, calls, async |call| {
        ask(&ledger, call).await
    })
    .await
}

/// [`all`] for the views, which `ask` makes of a snapshot.
pub async fn views<C, R>(
    store: &(impl GraphReader + ?Sized),
    calls: &[C],
    ask: impl AsyncFn(&dyn GraphReader, &C) -> Result<R>,
) -> Result<Vec<Result<R>>> {
    let answers = Answers::default();
    answered(store, &answers, calls, async |call| {
        ask(&answers, call).await
    })
    .await
}

async fn answered<C, R>(
    store: &(impl GraphReader + ?Sized),
    answers: &Answers,
    calls: &[C],
    ask: impl AsyncFn(&C) -> Result<R>,
) -> Result<Vec<Result<R>>> {
    for _ in 0..ROUNDS {
        let mut replies = Vec::with_capacity(calls.len());
        for call in calls {
            replies.push(ask(call).await);
        }
        let asked = std::mem::take(&mut *locked(&answers.asked));
        if asked.is_empty() {
            return Ok(replies);
        }
        for ((query, vars), rows) in asked {
            let (keys, rows): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
            let docs = if batchable(&query) {
                read_each(store, &query, &vars, &rows).await?
            } else {
                let mut docs = Vec::with_capacity(rows.len());
                for row in &rows {
                    docs.push(store.read(&query, &vars, row).await?);
                }
                docs
            };
            let keyed = keys.into_iter().map(|key| (query.clone(), key)).zip(docs);
            locked(&answers.known).extend(keyed);
        }
    }
    panic!("a read that still words new queries after {ROUNDS} rounds")
}
