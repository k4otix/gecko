//! `RouterGraphStore`: the engine-side implementation of the neutral
//! [`GraphStore`] seam over [`TypeDbRouter`].
//!
//! This is the engine's half of the memory store's firewall. The store builds
//! injection-safe query text + typed [`GraphValue`] params and never sees a driver
//! type; this adapter maps those onto the concrete `typedb-driver` `Value`/`given`
//! machinery, runs a whole write batch in one transaction (atomic), and streams
//! read documents back as JSON. The runtime constructs one of these and injects it
//! into the ledger, so the ledger's production dependencies exclude the engine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use async_trait::async_trait;
use futures_util::StreamExt;
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
    RowCountMismatch, distinct_string_values, validate_read_rows,
};
use tokio::sync::{Mutex, OnceCell};
use typedb_driver::Transaction;
use typedb_driver::answer::QueryAnswer;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::db::router::{
    DbError, GraphHandle, TypeDbRouter, WriteTransaction, classify, is_isolation_conflict,
    query_failed,
};
use crate::db::unknown_label::schema_mismatch;
use crate::db::write_stamp::{
    graph_datetime, has_write_stamp, resolve_write_stamp, unresolved_stamp, with_write_stamp,
};

/// A [`GraphStore`] backed by a TypeDB connection.
///
/// Reads open independent transactions and run concurrently, and a
/// [`snapshot`](GraphSnapshots::snapshot) answers a run of reads from one; writes
/// are serialized one-at-a-time through the router's writer gate and each commits
/// atomically, so a belief-tier write never overlaps another and never blocks a
/// recall. A store
/// built with [`new`](Self::new) locks its router exactly once, lazily, to
/// establish the connection and cache a [`GraphHandle`]; one built with
/// [`from_handle`](Self::from_handle) never locks a router. Every query bypasses
/// the router lock once a handle is held.
pub struct RouterGraphStore {
    source: ConnectionSource,
    /// The first lost-server error any operation met.
    unreachable: StdMutex<Option<DbError>>,
    /// Raised by every lost-server error, and never lowered.
    stop: Arc<AtomicBool>,
}

/// Where a [`RouterGraphStore`] gets its [`GraphHandle`].
enum ConnectionSource {
    /// A shared router, connected and cached on first use.
    Lazy {
        router: Arc<Mutex<TypeDbRouter>>,
        handle: OnceCell<GraphHandle>,
    },
    /// A handle the caller already established.
    Ready(GraphHandle),
}

impl RouterGraphStore {
    /// Wraps a shared router as a graph store.
    pub fn new(router: Arc<Mutex<TypeDbRouter>>) -> Self {
        Self::over(ConnectionSource::Lazy {
            router,
            handle: OnceCell::new(),
        })
    }

    /// Wraps an established connection handle as a graph store.
    pub fn from_handle(handle: GraphHandle) -> Self {
        Self::over(ConnectionSource::Ready(handle))
    }

    fn over(source: ConnectionSource) -> Self {
        Self {
            source,
            unreachable: StdMutex::new(None),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The flag raised when an operation of this store first loses the server.
    pub fn stop_flag(&self) -> &Arc<AtomicBool> {
        &self.stop
    }

    /// The first lost-server error an operation of this store met, taken once.
    pub fn take_unreachable(&self) -> Option<DbError> {
        self.unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The epistemic error of a failed connection or transaction step. A lost
    /// server is [`EpistemicError::Unreachable`] with the error's own message, is
    /// recorded if it is the first, and raises the stop flag; any other class is a
    /// storage error.
    fn epistemic_error(&self, err: DbError) -> EpistemicError {
        let DbError::Unreachable(message) = &err else {
            return store_err(err);
        };
        let mapped = EpistemicError::Unreachable(message.clone());
        let mut first = self
            .unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if first.is_none() && !self.stop.load(Ordering::SeqCst) {
            *first = Some(err);
        }
        self.stop.store(true, Ordering::SeqCst);
        mapped
    }

    /// The epistemic error of a graph op on one of `handle`'s transactions: a
    /// connection failure is classified as one, and a lost server discards the
    /// connection the handle came from.
    fn op_error(&self, handle: &GraphHandle, err: GraphOpError) -> EpistemicError {
        match err {
            GraphOpError::Driver(e) => match handle.connection_failure(&e) {
                Some(failure) => self.epistemic_error(failure),
                None => schema_mismatch(&e).unwrap_or_else(|| store_err(e)),
            },
            GraphOpError::Refused(e) => e,
        }
    }

    /// Runs `ops` in `wtx`, a transaction `handle` began, and commits it.
    async fn run_and_commit(
        &self,
        handle: &GraphHandle,
        wtx: WriteTransaction,
        ops: &[GraphWrite],
    ) -> Result<(), BatchError> {
        run_writes(wtx.transaction(), ops)
            .await
            .map_err(|e| BatchError {
                conflict: matches!(&e, GraphOpError::Driver(d) if is_isolation_conflict(d)),
                error: self.op_error(handle, e),
            })?;
        wtx.commit_or_conflict().await.map_err(|e| BatchError {
            conflict: e.conflict,
            error: self.epistemic_error(e.error),
        })
    }

    /// The connection handle. A lazy store connects and caches it on first use; a
    /// failed connect is not cached, so a later call retries.
    async fn handle(&self) -> Result<&GraphHandle, EpistemicError> {
        match &self.source {
            ConnectionSource::Lazy { router, handle } => handle
                .get_or_try_init(|| async { router.lock().await.graph_handle().await })
                .await
                .map_err(|e| self.epistemic_error(e)),
            ConnectionSource::Ready(handle) => Ok(handle),
        }
    }
}

impl RouterGraphStore {
    /// Runs `ops` as [`GraphStore::write`] does, except that a batch refused because a
    /// concurrent transaction wrote what it touches is [`EpistemicError::Contended`]:
    /// nothing was written, and the caller may read again and retry.
    pub async fn write_or_contend(&self, ops: &[GraphWrite]) -> Result<(), EpistemicError> {
        self.write_batch(ops)
            .await
            .map(drop)
            .map_err(BatchError::or_contended)
    }

    /// Runs `ops` in one write transaction and commits it. Returns the instant the batch's
    /// write stamps resolved to, if it holds any.
    async fn write_batch(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, BatchError> {
        let handle = self.handle().await?;
        let wtx = handle
            .begin_write()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        // Stamped under the writer gate, so stamps follow commit order.
        let (ops, stamp) = resolve_write_stamp(ops, Some(handle.stamper()))?;
        self.run_and_commit(handle, wtx, &ops).await?;
        Ok(stamp)
    }
}

/// Why a write batch failed. Nothing of it was written.
struct BatchError {
    /// A concurrent transaction committed a conflicting write first.
    conflict: bool,
    error: EpistemicError,
}

impl BatchError {
    /// The error, with a conflict as [`EpistemicError::Contended`].
    fn or_contended(self) -> EpistemicError {
        match self.error {
            EpistemicError::Storage(message) if self.conflict => EpistemicError::Contended(message),
            error => error,
        }
    }
}

impl From<EpistemicError> for BatchError {
    fn from(error: EpistemicError) -> Self {
        Self {
            conflict: false,
            error,
        }
    }
}

/// Maps a neutral [`GraphValue`] onto the driver's `given`-row value.
fn entry(v: &GraphValue) -> Result<GivenRowEntry, EpistemicError> {
    Ok(GivenRowEntry::Value(match v {
        GraphValue::String(s) => Value::String(s.clone()),
        GraphValue::Datetime(dt) => Value::Datetime(graph_datetime(*dt)),
        GraphValue::Double(d) => Value::Double(*d),
        GraphValue::Long(i) => Value::Integer(*i),
        GraphValue::Boolean(b) => Value::Boolean(*b),
        GraphValue::Vector(v) => Value::Vector(v.clone()),
        GraphValue::WriteStamp => return Err(unresolved_stamp()),
    }))
}

fn entries(row: &[GraphValue]) -> Result<Vec<GivenRowEntry>, EpistemicError> {
    row.iter().map(entry).collect()
}

fn store_err<E: std::fmt::Display>(e: E) -> EpistemicError {
    EpistemicError::Storage(e.to_string())
}

/// Why a graph op failed: the driver's own error, kept typed so the caller can
/// tell a lost server from a refused query, or a refusal of the op itself.
pub(crate) enum GraphOpError {
    Driver(Box<typedb_driver::Error>),
    Refused(EpistemicError),
}

impl From<typedb_driver::Error> for GraphOpError {
    fn from(e: typedb_driver::Error) -> Self {
        Self::Driver(Box::new(e))
    }
}

impl GraphOpError {
    /// The storage error of an op on a transaction no [`GraphHandle`] began.
    fn into_error(self) -> EpistemicError {
        match self {
            Self::Driver(e) => store_err(e),
            Self::Refused(e) => e,
        }
    }

    /// The error of an op on a sync's transaction, `what` leading the message.
    pub(crate) fn into_db_error(self, what: &str) -> DbError {
        match self {
            Self::Driver(e) => query_failed(what)(*e),
            Self::Refused(e) => DbError::Query(format!("{what}: {e}")),
        }
    }
}

/// Drains the answer of write op `op` and fails unless it produced exactly
/// `expected` rows.
async fn check_row_count(
    answer: QueryAnswer,
    op: usize,
    expected: usize,
    query: &str,
) -> Result<(), GraphOpError> {
    let head: String = query.chars().take(80).collect();
    if !answer.is_row_stream() {
        return Err(GraphOpError::Refused(EpistemicError::Storage(format!(
            "write op {op} answer is not a row stream: {head}"
        ))));
    }
    let mut stream = answer.into_rows();
    let mut got = 0usize;
    while let Some(item) = stream.next().await {
        item?;
        got += 1;
    }
    if got != expected {
        return Err(GraphOpError::Refused(
            RowCountMismatch { op, expected, got }.into_error(&head),
        ));
    }
    Ok(())
}

/// Runs `ops` in order inside `tx`, which the caller owns and commits. Ops with no
/// rows are skipped; an op with no `vars` runs its query text as-is; otherwise its
/// rows are bound through a `given` stage. Any failure, including an
/// `expect_rows` mismatch, is returned so the caller can drop `tx` uncommitted
/// and roll back every op.
pub async fn run_graph_writes(
    tx: &typedb_driver::Transaction,
    ops: &[GraphWrite],
) -> Result<(), EpistemicError> {
    run_writes(tx, ops).await.map_err(GraphOpError::into_error)
}

/// Threshold above which a graph query emits a warning log.
const SLOW_QUERY_MS: u64 = 500;

/// The first 48 characters of `query` with newlines and runs of whitespace
/// collapsed into single spaces, for structured query logs (never carries
/// parameter values).
fn query_head(query: &str) -> String {
    let mut out = String::with_capacity(48);
    let mut chars = 0usize;
    let mut prev_space = true;
    for ch in query.chars() {
        let c = if ch.is_whitespace() { ' ' } else { ch };
        if c == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        out.push(c);
        chars += 1;
        if chars >= 48 {
            break;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Emits structured query timing at `debug`, escalating to `warn` at
/// [`SLOW_QUERY_MS`]. Only logs static query prefixes, never parameter values.
fn log_query(
    kind: &'static str,
    query: &str,
    input_rows: usize,
    output_rows: usize,
    started: Instant,
) {
    let duration_ms = started.elapsed().as_millis() as u64;
    if duration_ms >= SLOW_QUERY_MS {
        let query_head = query_head(query);
        tracing::warn!(
            kind,
            input_rows,
            output_rows,
            duration_ms,
            query_head = %query_head,
            "slow graph query"
        );
    } else if tracing::enabled!(tracing::Level::DEBUG) {
        let query_head = query_head(query);
        tracing::debug!(
            kind,
            input_rows,
            output_rows,
            duration_ms,
            query_head = %query_head,
            "graph query"
        );
    }
}

/// [`run_graph_writes`], with a driver error kept typed.
pub(crate) async fn run_writes(
    tx: &typedb_driver::Transaction,
    ops: &[GraphWrite],
) -> Result<(), GraphOpError> {
    for (index, op) in ops.iter().enumerate() {
        if op.rows.is_empty() {
            continue; // no-op, matching the syncer's `run_rows` convention.
        }
        let started = Instant::now();
        let input_rows = if op.vars.is_empty() { 0 } else { op.rows.len() };
        let answer = if op.vars.is_empty() {
            // Parameterless write: run the query text as-is.
            tx.query(&op.query).await?
        } else {
            let mut given = GivenRows::new(op.vars.clone(), op.rows.len());
            for row in &op.rows {
                given.push_row(entries(row).map_err(GraphOpError::Refused)?)?;
            }
            tx.query_with_rows(&op.query, given).await?
        };
        let output_rows = if let Some(per_row) = op.expect_rows {
            let expected = per_row * op.rows.len();
            check_row_count(answer, index, expected, &op.query).await?;
            expected
        } else {
            0
        };
        log_query("write", &op.query, input_rows, output_rows, started);
    }
    Ok(())
}

#[async_trait]
impl GraphStore for RouterGraphStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        self.write_batch(ops).await.map_err(|e| e.error)
    }

    async fn write_above(
        &self,
        ops: &[GraphWrite],
        floor: DateTime,
    ) -> Result<DateTime, EpistemicError> {
        if !has_write_stamp(ops) {
            return Err(EpistemicError::Storage(
                "a batch stamped above a floor holds no write stamp".into(),
            ));
        }
        let handle = self.handle().await?;
        let wtx = handle
            .begin_write()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        // Stamped under the writer gate, so stamps follow commit order.
        let stamp = handle.stamper().stamp_above(floor);
        self.run_and_commit(handle, wtx, &with_write_stamp(ops, stamp))
            .await
            .map_err(BatchError::or_contended)?;
        Ok(stamp)
    }
}

#[async_trait]
impl GraphReader for RouterGraphStore {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        let handle = self.handle().await?;
        let tx = handle
            .begin_read()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        read_tx(&tx, query, vars, row)
            .await
            .map_err(|e| self.op_error(handle, e))
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        validate_read_rows(vars, rows)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let handle = self.handle().await?;
        let tx = handle
            .begin_read()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        read_rows_tx(&tx, query, vars, rows)
            .await
            .map_err(|e| self.op_error(handle, e))
    }

    async fn read_until(
        &self,
        queries: &[String],
        vars: &[String],
        row: &[GraphValue],
        min_distinct: usize,
        key: &str,
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        let handle = self.handle().await?;
        let tx = handle
            .begin_read()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        let read = async {
            let mut docs = Vec::new();
            for query in queries {
                docs = read_tx(&tx, query, vars, row).await?;
                if distinct_string_values(&docs, key) >= min_distinct {
                    break;
                }
            }
            Ok(docs)
        };
        read.await.map_err(|e| self.op_error(handle, e))
    }
}

#[async_trait]
impl GraphSnapshots for RouterGraphStore {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError> {
        let handle = self.handle().await?;
        let tx = handle
            .begin_read()
            .await
            .map_err(|e| self.epistemic_error(e))?;
        Ok(Box::new(StoreSnapshot {
            store: self,
            handle,
            tx,
        }))
    }
}

/// A reader answering every read from one transaction of its store, reporting a
/// lost server to the store as the store's own reads do.
struct StoreSnapshot<'a> {
    store: &'a RouterGraphStore,
    handle: &'a GraphHandle,
    tx: Transaction,
}

#[async_trait]
impl GraphReader for StoreSnapshot<'_> {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        read_tx(&self.tx, query, vars, row)
            .await
            .map_err(|e| self.store.op_error(self.handle, e))
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        validate_read_rows(vars, rows)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        read_rows_tx(&self.tx, query, vars, rows)
            .await
            .map_err(|e| self.store.op_error(self.handle, e))
    }
}

/// A [`GraphReader`] answering every read from one read transaction, so a caller
/// making several reads sees one snapshot of the database. The transaction closes
/// when the reader is dropped.
pub struct TransactionReader {
    handle: GraphHandle,
    tx: Transaction,
}

impl TransactionReader {
    /// Opens the read transaction the reader answers from.
    pub async fn open(handle: GraphHandle) -> Result<TransactionReader, DbError> {
        let tx = handle.begin_read().await?;
        Ok(TransactionReader { handle, tx })
    }

    fn op_error(&self, err: GraphOpError) -> EpistemicError {
        match err {
            GraphOpError::Driver(e) => match self.handle.connection_failure(&e) {
                Some(DbError::Unreachable(message)) => EpistemicError::Unreachable(message),
                Some(other) => store_err(other),
                None => schema_mismatch(&e).unwrap_or_else(|| store_err(e)),
            },
            GraphOpError::Refused(e) => e,
        }
    }
}

#[async_trait]
impl GraphReader for TransactionReader {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        read_tx(&self.tx, query, vars, row)
            .await
            .map_err(|e| self.op_error(e))
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        validate_read_rows(vars, rows)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        read_rows_tx(&self.tx, query, vars, rows)
            .await
            .map_err(|e| self.op_error(e))
    }
}

/// A [`GraphReader`] over a transaction borrowed from its owner, such as a sync's
/// write transaction, so a reader sees that transaction's own uncommitted writes.
pub(crate) struct TxReader<'a>(pub(crate) &'a Transaction);

impl TxReader<'_> {
    /// A lost server stays [`EpistemicError::Unreachable`]; the transaction's owner
    /// reports it to its router.
    fn op_error(err: GraphOpError) -> EpistemicError {
        match err {
            GraphOpError::Driver(e) => {
                let mismatch = schema_mismatch(&e);
                match classify(*e, DbError::Query) {
                    DbError::Unreachable(message) => EpistemicError::Unreachable(message),
                    other => mismatch.unwrap_or_else(|| store_err(other)),
                }
            }
            GraphOpError::Refused(e) => e,
        }
    }
}

#[async_trait]
impl GraphReader for TxReader<'_> {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        read_tx(self.0, query, vars, row)
            .await
            .map_err(Self::op_error)
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        validate_read_rows(vars, rows)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        read_rows_tx(self.0, query, vars, rows)
            .await
            .map_err(Self::op_error)
    }
}

/// Runs read `query` on `tx`, binding `row` through one `given` row when `vars` is
/// non-empty.
async fn read_tx(
    tx: &Transaction,
    query: &str,
    vars: &[String],
    row: &[GraphValue],
) -> Result<Vec<serde_json::Value>, GraphOpError> {
    let started = Instant::now();
    let input_rows = usize::from(!vars.is_empty());
    let answer = if vars.is_empty() {
        tx.query(query).await?
    } else {
        let mut given = GivenRows::new(vars.to_vec(), 1);
        given.push_row(entries(row).map_err(GraphOpError::Refused)?)?;
        tx.query_with_rows(query, given).await?
    };
    let docs = collect_documents(answer).await?;
    log_query("read", query, input_rows, docs.len(), started);
    Ok(docs)
}

/// Runs read `query` on `tx` once over every row of `rows`, bound through a `given`
/// stage.
async fn read_rows_tx(
    tx: &Transaction,
    query: &str,
    vars: &[String],
    rows: &[Vec<GraphValue>],
) -> Result<Vec<serde_json::Value>, GraphOpError> {
    let started = Instant::now();
    let mut given = GivenRows::new(vars.to_vec(), rows.len());
    for row in rows {
        given.push_row(entries(row).map_err(GraphOpError::Refused)?)?;
    }
    let answer = tx.query_with_rows(query, given).await?;
    let docs = collect_documents(answer).await?;
    log_query("read_rows", query, rows.len(), docs.len(), started);
    Ok(docs)
}

/// Drains a document-stream answer into JSON values. A read that ends in anything
/// but `fetch` is refused, and a stream error is returned, never treated as the end
/// of the results.
async fn collect_documents(answer: QueryAnswer) -> Result<Vec<serde_json::Value>, GraphOpError> {
    if !answer.is_document_stream() {
        return Err(GraphOpError::Refused(EpistemicError::InvalidInput(
            "a graph read must end in `fetch { … };`; this query returns no documents".into(),
        )));
    }
    let mut out = Vec::new();
    let mut stream = answer.into_documents();
    while let Some(item) = stream.next().await {
        let doc = item?;
        let json = serde_json::to_value(doc.into_json())
            .map_err(|e| GraphOpError::Refused(store_err(e)))?;
        out.push(json);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::router::DbConfig;

    /// A borrowed transaction's reader maps an unknown label to a schema mismatch
    /// and a refused connection to a lost server.
    #[test]
    fn a_borrowed_transaction_reader_classifies_unknown_labels_and_lost_servers() {
        let unknown = typedb_driver::Error::Other("[INF2] Type label 'x' not found.".into());
        let err = TxReader::op_error(GraphOpError::Driver(Box::new(unknown)));
        assert!(
            matches!(&err, EpistemicError::SchemaMismatch { label: Some(l), .. } if l == "x"),
            "{err:?}"
        );
        let refused = typedb_driver::Error::Connection(
            typedb_driver::error::ConnectionError::ConnectionRefusedNetworking,
        );
        let err = TxReader::op_error(GraphOpError::Driver(Box::new(refused)));
        assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
    }

    #[test]
    fn a_placeholder_reaching_the_driver_unresolved_is_refused() {
        let err = entry(&GraphValue::WriteStamp).expect_err("refused");
        assert!(
            matches!(&err, EpistemicError::Storage(m) if m == "write stamp placeholder with no stamper"),
            "{err:?}"
        );
    }

    #[test]
    fn the_graph_store_from_a_handle_never_locks_a_router() {
        // A `GraphHandle` needs a live driver, so the `Ready` side is pinned by
        // signature: `from_handle` takes only a handle, never a router.
        let _: fn(GraphHandle) -> RouterGraphStore = RouterGraphStore::from_handle;

        let router = Arc::new(Mutex::new(TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        })));
        let store = RouterGraphStore::new(router);
        assert!(matches!(store.source, ConnectionSource::Lazy { .. }));
    }

    /// A store over a router whose address nothing listens on.
    fn unconnected_store() -> RouterGraphStore {
        RouterGraphStore::new(Arc::new(Mutex::new(TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        }))))
    }

    fn flag_raised(store: &RouterGraphStore) -> bool {
        store.stop_flag().load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn a_lost_server_is_unreachable_and_recorded() {
        let store = unconnected_store();
        let err = store.epistemic_error(DbError::Unreachable("refused".into()));
        assert!(
            matches!(&err, EpistemicError::Unreachable(m) if m == "refused"),
            "{err:?}"
        );
        assert!(flag_raised(&store));
        assert!(
            matches!(store.take_unreachable(), Some(DbError::Unreachable(m)) if m == "refused")
        );
        assert!(
            store.take_unreachable().is_none(),
            "the record is taken once"
        );
    }

    #[test]
    fn credentials_and_config_stay_storage_errors() {
        let store = unconnected_store();
        for err in [
            DbError::Auth("x".into()),
            DbError::ConnectionConfig("x".into()),
        ] {
            let mapped = store.epistemic_error(err);
            assert!(matches!(mapped, EpistemicError::Storage(_)), "{mapped:?}");
        }
        assert!(!flag_raised(&store));
        assert!(store.take_unreachable().is_none());
    }

    #[test]
    fn only_the_first_loss_is_recorded() {
        let store = unconnected_store();
        store.epistemic_error(DbError::Unreachable("first".into()));
        store.epistemic_error(DbError::Unreachable("second".into()));
        store.epistemic_error(DbError::Query("q".into()));
        assert!(matches!(store.take_unreachable(), Some(DbError::Unreachable(m)) if m == "first"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lazy_store_that_cannot_connect_is_unreachable() {
        let store = unconnected_store();
        let err = store
            .read("match entity $t; fetch { \"t\": $t };", &[], &[])
            .await
            .expect_err("nothing listens");
        assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
        assert!(flag_raised(&store));
    }

    #[test]
    fn query_head_collapses_whitespace_and_caps_length() {
        let head = query_head(
            "  match\n  $b isa belief,\n\thas concept-id $id;\n  fetch { \"id\": $id };",
        );
        assert!(!head.contains('\n'), "{head}");
        assert!(!head.contains('\t'), "{head}");
        assert!(head.chars().count() <= 48, "{head}");
        assert_eq!(head, "match $b isa belief, has concept-id $id; fetch {");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_snapshot_on_a_store_that_cannot_connect_is_unreachable_and_recorded() {
        let store = unconnected_store();
        let err = store.snapshot().await.err().expect("nothing listens");
        assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
        assert!(flag_raised(&store));
        assert!(matches!(
            store.take_unreachable(),
            Some(DbError::Unreachable(_))
        ));
    }
}
