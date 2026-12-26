//! Stores that let a rival act at a chosen moment of a write.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
    WriteClock,
};
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::task::block_in_place;

type Result<T> = std::result::Result<T, EpistemicError>;

/// What a rival does, each time it is let in.
pub type Rival = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Boxes `act` as a [`Rival`]. `act` returns a future that owns what it uses.
pub fn rival<F>(act: impl Fn() -> F + Send + Sync + 'static) -> Rival
where
    F: Future<Output = ()> + Send + 'static,
{
    Box::new(move || Box::pin(act()))
}

/// When a [`RivalStore`] lets its rival in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// A snapshot is open and nothing has been read from it.
    SnapshotOpen,
    /// The preconditions are read and the batch's transaction is not open yet.
    BeforeBatch,
}

/// A store that runs a rival at one moment, the first `times` times it comes, and counts
/// the batches it is given.
pub struct RivalStore {
    inner: Arc<RouterGraphStore>,
    moment: Moment,
    /// How many more times the rival is let in.
    left: Mutex<usize>,
    rival: Rival,
    batches: AtomicUsize,
}

impl RivalStore {
    pub fn new(
        inner: Arc<RouterGraphStore>,
        moment: Moment,
        times: usize,
        rival: Rival,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            moment,
            left: Mutex::new(times),
            rival,
            batches: AtomicUsize::new(0),
        })
    }

    /// How many batches the store was given, refused ones included.
    pub fn batches(&self) -> usize {
        self.batches.load(Ordering::SeqCst)
    }

    async fn reached(&self, moment: Moment) {
        if moment != self.moment || !self.take_turn() {
            return;
        }
        (self.rival)().await;
    }

    fn take_turn(&self) -> bool {
        let mut left = self.left.lock().unwrap();
        let some_left = *left > 0;
        *left = left.saturating_sub(1);
        some_left
    }
}

#[async_trait]
impl GraphReader for RivalStore {
    async fn read(&self, query: &str, vars: &[String], row: &[GraphValue]) -> Result<Vec<Value>> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphSnapshots for RivalStore {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>> {
        let snapshot = self.inner.snapshot().await?;
        self.reached(Moment::SnapshotOpen).await;
        Ok(snapshot)
    }
}

#[async_trait]
impl GraphStore for RivalStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>> {
        self.batches.fetch_add(1, Ordering::SeqCst);
        self.reached(Moment::BeforeBatch).await;
        self.inner.write(ops).await
    }

    async fn write_above(&self, ops: &[GraphWrite], floor: DateTime) -> Result<DateTime> {
        self.batches.fetch_add(1, Ordering::SeqCst);
        self.reached(Moment::BeforeBatch).await;
        self.inner.write_above(ops, floor).await
    }
}

/// The wall clock, running a rival the first time it is read. The engine's store reads its
/// clock with the batch's transaction open, so what the rival commits makes that batch's
/// own commit conflict. Needs a multi-thread runtime.
pub struct RivalClock {
    left: AtomicUsize,
    rival: Rival,
}

impl RivalClock {
    pub fn new(rival: Rival) -> Arc<Self> {
        Arc::new(Self {
            left: AtomicUsize::new(1),
            rival,
        })
    }
}

impl WriteClock for RivalClock {
    fn now(&self) -> DateTime {
        if self.left.swap(0, Ordering::SeqCst) == 1 {
            block_in_place(|| Handle::current().block_on((self.rival)()));
        }
        chrono::Utc::now()
    }
}
