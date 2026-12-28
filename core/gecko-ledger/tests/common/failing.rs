//! A store that loses one batch to a storage error.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
};
use serde_json::Value;

type Result<T> = std::result::Result<T, EpistemicError>;

/// A store whose stamped batch `failing`, counted from 1, is refused and not written.
pub struct FailingStore {
    inner: Arc<RouterGraphStore>,
    failing: usize,
    batches: AtomicUsize,
}

impl FailingStore {
    pub fn new(inner: Arc<RouterGraphStore>, failing: usize) -> Arc<Self> {
        Arc::new(Self {
            inner,
            failing,
            batches: AtomicUsize::new(0),
        })
    }

    /// How many stamped batches the store was given, the failed one included.
    pub fn batches(&self) -> usize {
        self.batches.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl GraphReader for FailingStore {
    async fn read(&self, query: &str, vars: &[String], row: &[GraphValue]) -> Result<Vec<Value>> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphSnapshots for FailingStore {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>> {
        self.inner.snapshot().await
    }
}

#[async_trait]
impl GraphStore for FailingStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>> {
        self.inner.write(ops).await
    }

    async fn write_above(&self, ops: &[GraphWrite], floor: DateTime) -> Result<DateTime> {
        if self.batches.fetch_add(1, Ordering::SeqCst) + 1 == self.failing {
            return Err(EpistemicError::Storage("the disk is full".into()));
        }
        self.inner.write_above(ops, floor).await
    }
}
