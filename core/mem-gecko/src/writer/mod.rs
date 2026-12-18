//! The mem-gecko [`EpistemicWriter`](gecko_extension_api::EpistemicWriter) +
//! [`EpistemicReader`](gecko_extension_api::EpistemicReader) implementation.
//!
//! This is the load-bearing substrate-reasoning piece. Writes are **real TypeDB
//! writes** through the neutral [`GraphStore`] seam (mem owns its TQL; the engine
//! owns the driver). A belief write carries the belief's `belief-embedding` and
//! `embedding-model`, computed before its transaction opens; a belief that cannot be
//! embedded commits without them, with a warning. A supersede or retract that ends a
//! belief's currently believed rows drops its pair in the same transaction.
//!
//! Reads invoke the persisted substrate functions (`is-superseded`, `believed-at`,
//! `derivation-chain`, `gate`, `retrieval-score`, …) from read transactions and
//! layer the recency/ACT-R decay that TypeQL cannot express **here, in the Rust
//! Reader**. Present-state [`recall`](gecko_extension_api::EpistemicReader::recall)
//! asks TypeDB's vector search, which gates inside the query, so a
//! superseded/out-of-scope belief can never leak (invariant 8), when the writer has
//! an embedder; without one it uses the non-vector fallback.
//!
//! The implementation is split by concern: `reader` (persisted-function reads and
//! recall), `beliefs` (the writer trait), `edges` (the per-extension belief-edge
//! writer), `embed` (the embedding a belief write carries) and `rebuild` (the
//! needs-rebuild count and the rebuild).
//! Query text lives in the crate's `tql` module.

mod beliefs;
mod edges;
mod embed;
mod reader;
mod rebuild;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

pub use beliefs::RetractReport;
pub use rebuild::{EmbeddingRebuild, EmbeddingStatus};

use gecko_extension_api::{
    BeliefEdgeWriter, DateTime, Embedder, EpistemicError, GraphStore, MemId, SystemClock,
    WriteClock, WritePolicy,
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
/// an optional [`Embedder`]. Without one belief writes carry no embedding and
/// `recall` uses the non-vector fallback; with one `recall` is served from TypeDB's
/// vector search.
pub struct MemWriter {
    graph: Arc<dyn GraphStore>,
    embedder: Option<Arc<dyn Embedder>>,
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
    /// What "now" reads for whether a drafted window has already ended; recorded
    /// times in the graph come from the store's stamper.
    clock: Arc<dyn WriteClock>,
    /// The belief writes this writer's caller may make.
    write_policy: WritePolicy,
    /// How present-state recall asks TypeDB's vector search.
    vector_recall: VectorRecall,
}

impl MemWriter {
    /// Constructs a writer over the given graph seam and optional embedder.
    pub fn new(graph: Arc<dyn GraphStore>, embedder: Option<Arc<dyn Embedder>>) -> Self {
        Self {
            graph,
            embedder,
            record_retrieval_provenance: false,
            belief_edges: BeliefEdgeRegistry::default(),
            checked_relations: Mutex::new(HashSet::new()),
            clock: Arc::new(SystemClock),
            write_policy: WritePolicy::Unrestricted,
            vector_recall: VectorRecall::default(),
        }
    }

    /// This writer with `clock` as its "now", for tests.
    pub fn with_clock(mut self, clock: Arc<dyn WriteClock>) -> Self {
        self.clock = clock;
        self
    }

    /// A writer over `graph` with no embedder: belief writes carry no embedding and
    /// recall uses the non-vector fallback.
    pub fn without_embedder(graph: Arc<dyn GraphStore>) -> Self {
        Self::new(graph, None)
    }

    /// Enables/disables the retrieval-provenance write path (default off).
    /// Builder-style so the host can flip it on when the config requests it, before
    /// wrapping the writer in an `Arc`.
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

/// The count `key` of a counts document (a watermark, the embedding status); a
/// missing or non-count value is a storage error, never zero.
pub(crate) fn count_field(d: &Value, key: &str) -> Result<u64> {
    d.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| EpistemicError::Storage(format!("a document lacks a count `{key}`: {d}")))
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
