//! The mem-gecko [`EpistemicWriter`](gecko_extension_api::EpistemicWriter) +
//! [`EpistemicReader`](gecko_extension_api::EpistemicReader) implementation.
//!
//! This is the load-bearing substrate-reasoning piece. Writes are **real TypeDB
//! writes** through the neutral [`GraphStore`] seam (mem owns its TQL; the engine
//! owns the driver). A belief write carries the belief's `belief-embedding` and
//! `embedding-model`, computed before its transaction opens; a belief that cannot be
//! embedded commits without them, with a warning. The in-process index upsert (and
//! remove-on-supersede) is **best-effort after commit** — an upsert/remove failure
//! warns and **never** rolls back or fails the graph write; startup reconciliation
//! repairs it (invariant 8).
//!
//! Reads invoke the persisted substrate functions (`is-superseded`, `believed-at`,
//! `derivation-chain`, `gate`, `retrieval-score`, …) from read transactions and
//! layer the recency/ACT-R decay that TypeQL cannot express **here, in the Rust
//! Reader**. Present-state [`recall`](gecko_extension_api::EpistemicReader::recall)
//! asks TypeDB's vector search, which gates inside the query, when the writer has an
//! embedder alone; with an index as well it is index-seeded: the ANN only *generates
//! candidates*, and every candidate is fetched authoritatively and **gated** so a
//! superseded/out-of-scope id can never leak (invariant 8, the crux).
//!
//! The implementation is split by concern: `index` (startup reconciliation, index
//! hooks), `reader` (persisted-function reads and recall), `beliefs` (the writer
//! trait), `edges` (the per-extension belief-edge writer) and `embed` (the embedding
//! a belief write carries).
//! Query text lives in the crate's `tql` module.

mod beliefs;
mod edges;
mod embed;
mod index;
mod reader;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

pub use beliefs::RetractReport;
pub use index::{IndexChanged, IndexDrift, IndexReconciliation, IndexWatermark};

use gecko_extension_api::{
    BeliefEdgeWriter, DateTime, Embedder, EpistemicError, GraphStore, MemId, SemanticIndex,
    SystemClock, WriteClock, WritePolicy,
};
use serde_json::Value;

use crate::belief_edge::BeliefEdgeRegistry;
use crate::vector_recall::VectorRecall;

type Result<T> = std::result::Result<T, EpistemicError>;

/// Mints a fresh mem-id under `prefix` (e.g. `mem/ep`, `mem/bel`, `mem/anom`).
fn mint(prefix: &str) -> MemId {
    MemId(format!("{prefix}/{}", ulid::Ulid::generate()))
}

/// mem-gecko's epistemic writer + reader.
///
/// Holds the [`GraphStore`] (the sole production coupling to a graph backend) plus
/// an optional [`Embedder`] + [`SemanticIndex`]. Without an embedder belief writes
/// carry no embedding and `recall` uses the non-vector fallback; an embedder alone
/// serves `recall` from TypeDB's vector search; an embedder and an index seed it from
/// the index.
pub struct MemWriter {
    graph: Arc<dyn GraphStore>,
    embedder: Option<Arc<dyn Embedder>>,
    index: Option<Arc<dyn SemanticIndex>>,
    /// When on, `recall` stamps a `retrieval-event` + `surfaced` edges and
    /// `assert_belief` links the synthesized belief back to the retrieval(s) whose
    /// gated candidates overlap its evidence. Off ⇒ beliefs simply lack the
    /// retrieval axis and no retrieval-events are minted (no-drag preserved).
    record_retrieval_provenance: bool,
    /// The belief-edge relations each extension may write through its bound handle.
    belief_edges: BeliefEdgeRegistry,
    /// Relations whose declaration has passed the live-schema check against the
    /// database.
    checked_relations: Mutex<HashSet<String>>,
    /// Raised when an index update this writer attempted failed.
    index_drift: Arc<IndexDrift>,
    /// Set by every post-commit index update this writer starts.
    index_changed: Arc<IndexChanged>,
    /// What "now" reads for index reconciliation and for a batch the store returned
    /// no stamp for; recorded times in the graph come from the store's stamper.
    clock: Arc<dyn WriteClock>,
    /// The belief writes this writer's caller may make.
    write_policy: WritePolicy,
    /// How present-state recall asks TypeDB's vector search.
    vector_recall: VectorRecall,
}

impl MemWriter {
    /// Constructs a writer over the given graph seam and optional index stack.
    pub fn new(
        graph: Arc<dyn GraphStore>,
        embedder: Option<Arc<dyn Embedder>>,
        index: Option<Arc<dyn SemanticIndex>>,
    ) -> Self {
        Self {
            graph,
            embedder,
            index,
            record_retrieval_provenance: false,
            belief_edges: BeliefEdgeRegistry::default(),
            checked_relations: Mutex::new(HashSet::new()),
            index_drift: Arc::new(IndexDrift::default()),
            index_changed: Arc::new(IndexChanged::default()),
            clock: Arc::new(SystemClock),
            write_policy: WritePolicy::Unrestricted,
            vector_recall: VectorRecall::default(),
        }
    }

    /// This writer with `clock` as its "now" for index reconciliation and for a batch
    /// the store returned no stamp for, for tests.
    pub fn with_clock(mut self, clock: Arc<dyn WriteClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Shares `drift` with this writer, which raises it whenever an index update
    /// it attempts fails. A host that keeps the index open across runs passes the
    /// flag it reconciles by; without one the writer keeps its own.
    pub fn with_index_drift(mut self, drift: Arc<IndexDrift>) -> Self {
        self.index_drift = drift;
        self
    }

    /// Shares `changed` with this writer, so its host can read whether the run
    /// changed the index.
    pub fn with_index_changed(mut self, changed: Arc<IndexChanged>) -> Self {
        self.index_changed = changed;
        self
    }

    /// Whether this writer (or another sharing its [`IndexChanged`]) started a
    /// post-commit index update.
    pub fn index_changed(&self) -> bool {
        self.index_changed.is_marked()
    }

    /// Whether an index update this writer (or another sharing its
    /// [`IndexDrift`]) attempted has failed since the flag was last lowered.
    pub fn index_drifted(&self) -> bool {
        self.index_drift.is_raised()
    }

    /// A writer over `graph` with no index configured (index disabled).
    pub fn without_index(graph: Arc<dyn GraphStore>) -> Self {
        Self::new(graph, None, None)
    }

    /// Enables/disables the retrieval-provenance write path (default off).
    /// Builder-style so `gecko-bin` can flip it on when the index + config request
    /// it, before wrapping the writer in an `Arc`.
    pub fn with_retrieval_provenance(mut self, on: bool) -> Self {
        self.record_retrieval_provenance = on;
        self
    }

    /// This writer serving present-state recall from TypeDB's vector search as `r`
    /// says (default: the ladder at [`STUB_FLOOR`](crate::STUB_FLOOR)).
    pub fn with_vector_recall(mut self, r: VectorRecall) -> Self {
        self.vector_recall = r;
        self
    }

    /// This writer under `policy` as well as its current one: a policy only tightens,
    /// so an [`Agent`](WritePolicy::Agent) writer is never widened again.
    pub fn with_write_policy(mut self, policy: WritePolicy) -> Self {
        self.write_policy = self.write_policy.tighten(policy);
        self
    }

    /// The belief writes this writer's caller may make.
    pub fn write_policy(&self) -> WritePolicy {
        self.write_policy
    }

    /// Sets the belief-edge registry the bound edge writers check requests against.
    pub fn with_belief_edges(mut self, registry: BeliefEdgeRegistry) -> Self {
        self.belief_edges = registry;
        self
    }

    /// A belief-edge writer bound to `extension`: it writes only the relations the
    /// registry records as owned by that extension. Fails when the extension owns none.
    pub fn edge_writer_for(self: &Arc<Self>, extension: &str) -> Result<Arc<dyn BeliefEdgeWriter>> {
        if !self.belief_edges.declares_any(extension) {
            return Err(EpistemicError::InvalidInput(format!(
                "extension `{extension}` declares no belief edges"
            )));
        }
        Ok(Arc::new(edges::BoundEdgeWriter::new(
            self.clone(),
            extension,
        )))
    }
}

// ── JSON extraction + decay helpers (the Rust Reader's math) ─────────────────

fn str_field(d: &Value, k: &str) -> String {
    d.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

/// The string field `k` of a graph row whose query always binds it; a row without
/// it is a storage error, never an empty value.
pub(crate) fn required_str(d: &Value, k: &str) -> Result<String> {
    d.get(k)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| EpistemicError::Storage(format!("a graph row lacks its `{k}` field: {d}")))
}

pub(crate) fn f64_field(d: &Value, k: &str) -> Option<f64> {
    d.get(k).and_then(|v| v.as_f64())
}

pub(crate) fn dt_field(d: &Value, k: &str) -> Option<DateTime> {
    d.get(k).and_then(|v| v.as_str()).and_then(parse_dt)
}

/// Parses a datetime from a TypeDB fetch result (ISO, with or without fractional
/// seconds / offset), normalising to UTC.
pub(crate) fn parse_dt(s: &str) -> Option<DateTime> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(chrono::DateTime::from_naive_utc_and_offset(
                ndt,
                chrono::Utc,
            ));
        }
    }
    None
}

/// The count `key` of the watermark document; a missing or non-count value is a
/// storage error, never zero.
pub(crate) fn count_field(d: &Value, key: &str) -> Result<u64> {
    d.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| EpistemicError::Storage(format!("a watermark lacks a count `{key}`: {d}")))
}

/// The latest datetime `key` of the watermark document: `null` when no row has
/// one, and a storage error when it is missing or unreadable.
pub(crate) fn max_field(d: &Value, key: &str) -> Result<Option<DateTime>> {
    match d.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => parse_dt(s).map(Some).ok_or_else(|| {
            EpistemicError::Storage(format!("a watermark's `{key}` is not a datetime: {s}"))
        }),
        _ => Err(EpistemicError::Storage(format!(
            "a watermark lacks a datetime `{key}`: {d}"
        ))),
    }
}

/// Collects the `"id"` field from each doc, de-duplicated, order-preserving. Borrows
/// each id as `&str` for the seen-set and allocates only when pushing a new id.
fn dedup_ids(docs: &[Value]) -> Vec<String> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for d in docs {
        let id = d.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        if !id.is_empty() && seen.insert(id) {
            out.push(id.to_string());
        }
    }
    out
}

/// Reads `docs`' de-duplicated `"id"` fields and wraps each with `f` (the newtype
/// constructor). Factors the `dedup_ids(&docs).into_iter().map(..).collect()` tail
/// shared by the persisted-function readers.
fn dedup_mapped<T>(docs: &[Value], f: impl Fn(String) -> T) -> Vec<T> {
    dedup_ids(docs).into_iter().map(f).collect()
}
