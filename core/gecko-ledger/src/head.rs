//! The head, and the protocol of a batch that moves it (SPEC 4.1).

use async_trait::async_trait;
use gecko_extension_api::{DateTime, EpistemicError, GraphReader, GraphWrite, RowCountMismatch};

use crate::{Result, Store, row, tql};

/// How often a batch is tried before its caller is told to try again.
pub(crate) const ATTEMPTS: usize = 8;

/// What an attempt decided to write, with the reply that is true once it is written.
#[derive(Debug)]
pub(crate) struct Batch<T> {
    /// The ops to run after the head has moved. None at all means there is nothing to
    /// write: the head stays and the reply is returned.
    pub(crate) ops: Vec<GraphWrite>,
    pub(crate) reply: T,
}

/// An operation that moves the head, with everything about it that must not differ between
/// attempts, such as a minted id or an embedding.
#[async_trait]
pub(crate) trait Attempt: Sync {
    type Reply: Send;

    /// Checks the preconditions and builds the batch, reading from `snapshot` alone, or
    /// refuses. It runs again, on a new snapshot, each time another batch got there first.
    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Self::Reply>>;
}

/// Runs `attempt` until its batch commits, and returns its reply.
///
/// A batch commits only if the head is still where the attempt's snapshot had it, so what
/// the attempt read is still so. A refusal by the attempt, and any failure other than a
/// lost race, is returned at once.
pub(crate) async fn commit<A: Attempt>(store: &dyn Store, attempt: &A) -> Result<A::Reply> {
    for attempt_num in 1..=ATTEMPTS {
        let snapshot = store.snapshot().await?;
        let head = read(&*snapshot).await?;
        let Batch { ops, reply } = attempt.prepare(&*snapshot).await?;
        drop(snapshot);
        if ops.is_empty() {
            return Ok(reply);
        }
        let batch: Vec<GraphWrite> = std::iter::once(tql::head::move_op(head))
            .chain(ops)
            .collect();
        match store.write_above(&batch, head).await {
            Err(e) if lost(&e) => {
                tracing::debug!(attempt = attempt_num, "ledger.head_contended");
            }
            written => return written.map(|_| reply),
        }
    }
    tracing::warn!(attempts = ATTEMPTS, "ledger.head_exhausted");
    Err(never_won())
}

/// Whether `err` says that another batch moved the head first: the head match, which is
/// the first op, found it elsewhere, or the database refused the commit.
fn lost(err: &EpistemicError) -> bool {
    matches!(err, EpistemicError::Contended(_))
        || RowCountMismatch::from_error(err).is_some_and(|mismatch| mismatch.op == 0)
}

fn never_won() -> EpistemicError {
    EpistemicError::Contended("the memory changed on every attempt; try again".into())
}

/// Commits `ops`, a stamped batch that leaves the head alone. Two of them conflict only
/// when both write the first item of one actor or run, and the later one is tried again.
pub(crate) async fn commit_beside(store: &dyn Store, ops: &[GraphWrite]) -> Result<()> {
    for attempt in 1..=ATTEMPTS {
        // The epoch is below every clock, so it sets no floor.
        match store.write_above(ops, DateTime::UNIX_EPOCH).await {
            Err(EpistemicError::Contended(_)) => {
                tracing::debug!(attempt, "ledger.head_contended");
            }
            written => return written.map(drop),
        }
    }
    tracing::warn!(attempts = ATTEMPTS, "ledger.head_exhausted");
    Err(never_won())
}

/// Writes the head, at the Unix epoch and so below every real stamp, unless there is one.
/// Of two that race the database refuses one, which then finds the other's.
pub(crate) async fn init(store: &dyn Store) -> Result<()> {
    if stamp(store).await?.is_some() {
        return Ok(());
    }
    let created = store
        .write(&[tql::head::create_op(DateTime::UNIX_EPOCH)])
        .await;
    match created {
        Err(refused) if stamp(store).await?.is_none() => Err(refused),
        _ => Ok(()),
    }
}

/// Refuses a graph [`Ledger::init`](crate::Ledger::init) never ran on, as a `SchemaMismatch`
/// of `ledger-head`. A write checks this itself; a read of such a graph would instead answer
/// that it is empty.
pub async fn require_head(snapshot: &dyn GraphReader) -> Result<()> {
    read(snapshot).await.map(drop)
}

/// The stamp the head is at. A database without a head is one [`init`] never ran on.
pub(crate) async fn read(snapshot: &dyn GraphReader) -> Result<DateTime> {
    stamp(snapshot)
        .await?
        .ok_or_else(|| EpistemicError::SchemaMismatch {
            label: Some("ledger-head".into()),
            message: "the ledger is not initialised; initialise it before using it".into(),
        })
}

/// The stamp the head is at, or `None` without a head.
async fn stamp(reader: &(impl GraphReader + ?Sized)) -> Result<Option<DateTime>> {
    let docs = tql::head::read().run(reader).await?;
    docs.first()
        .map(|doc| row::datetime(doc, "stamp"))
        .transpose()
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use gecko_extension_api::{GraphSnapshots, GraphStore, GraphValue};
    use serde_json::{Value, json};

    use super::*;

    /// A store whose head never moves and whose writes end as scripted, then succeed.
    #[derive(Default)]
    struct Scripted {
        outcomes: Mutex<VecDeque<EpistemicError>>,
        writes: Mutex<usize>,
    }

    impl Scripted {
        fn failing(outcomes: impl IntoIterator<Item = EpistemicError>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                ..Self::default()
            }
        }

        fn writes(&self) -> usize {
            *self.writes.lock().unwrap()
        }
    }

    #[async_trait]
    impl GraphReader for Scripted {
        async fn read(&self, _: &str, _: &[String], _: &[GraphValue]) -> Result<Vec<Value>> {
            Ok(vec![json!({ "stamp": "2026-01-01T00:00:00.000000000" })])
        }
    }

    #[async_trait]
    impl GraphSnapshots for Scripted {
        async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>> {
            Ok(Box::new(Scripted::default()))
        }
    }

    #[async_trait]
    impl GraphStore for Scripted {
        async fn write(&self, _: &[GraphWrite]) -> Result<Option<DateTime>> {
            unreachable!("a batch that moves the head is stamped above it")
        }

        async fn write_above(&self, _: &[GraphWrite], floor: DateTime) -> Result<DateTime> {
            *self.writes.lock().unwrap() += 1;
            match self.outcomes.lock().unwrap().pop_front() {
                Some(refusal) => Err(refusal),
                None => Ok(floor),
            }
        }
    }

    fn mismatch(op: usize) -> EpistemicError {
        RowCountMismatch {
            op,
            expected: 1,
            got: 0,
        }
        .into_error("match")
    }

    /// Writes its ops whatever the snapshot holds.
    struct Writes(Vec<GraphWrite>);

    #[async_trait]
    impl Attempt for Writes {
        type Reply = u8;

        async fn prepare(&self, _: &dyn GraphReader) -> Result<Batch<u8>> {
            Ok(Batch {
                ops: self.0.clone(),
                reply: 7,
            })
        }
    }

    async fn commit_one(store: &Scripted) -> Result<u8> {
        let op = GraphWrite::plain("insert $x isa thing;");
        commit(store, &Writes(vec![op])).await
    }

    /// catches: a batch that can never commit repeated eight times and then reported as a
    /// busy database, or a lost one not repeated.
    #[tokio::test]
    async fn only_a_lost_batch_is_tried_again() {
        let lost = [mismatch(0), EpistemicError::Contended("conflict".into())];
        let store = Scripted::failing(lost);
        commit_one(&store).await.expect("the third try commits");
        assert_eq!(store.writes(), 3);

        for refusal in [mismatch(1), EpistemicError::Storage("full".into())] {
            let text = refusal.to_string();
            let store = Scripted::failing([refusal]);
            let err = commit_one(&store).await.unwrap_err();
            assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");
            assert_eq!((err.to_string(), store.writes()), (text, 1));
        }
    }

    /// catches: a call with nothing to write moving the head, which makes every other
    /// writer start again for nothing.
    #[tokio::test]
    async fn an_empty_batch_is_not_written() {
        let store = Scripted::default();
        assert_eq!(commit(&store, &Writes(Vec::new())).await.unwrap(), 7);
        assert_eq!(store.writes(), 0);
    }
}
