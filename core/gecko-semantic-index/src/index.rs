//! [`HnswIndex`] — the concrete HNSW retrieval accelerator, plus the
//! [`NoopIndex`] used when the accelerator is disabled.
//!
//! `HnswIndex` wraps an `hnsw_rs` ANN graph over **L2-normalized** vectors under a
//! cosine distance, denormalizes a coarse [`FilterMeta`] per id for cheap
//! pre-filtering, and persists a file-serialized snapshot (a header `{model_id,
//! dim}` + the live entries) so a warm start skips the rebuild. It is a **pure,
//! rebuildable accelerator** (invariant 8): a missing, oversized, corrupt or
//! invalid file, or a model-id bump, opens empty, and the writer's startup
//! reconciliation refills it from the graph.
//!
//! `hnsw_rs` has no in-place update or delete, so this wraps it with a live-id map:
//! an `upsert` of an existing concept inserts a fresh internal id and drops the old
//! one from the live set (the stale graph node becomes an inert tombstone), and
//! `remove` drops the concept from the live set. Stale internal ids surfaced by the
//! ANN search are filtered out at query time; `reset` and `remove_many` reclaim them
//! by building a clean graph.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use gecko_extension_api::{ConceptId, EpistemicError, FilterMeta, SemanticIndex, Visibility};
use hnsw_rs::prelude::{DistCosine, Hnsw, Neighbour};
use serde::{Deserialize, Serialize};

use crate::IndexLock;
use crate::params;

type Result<T> = std::result::Result<T, EpistemicError>;

/// Distinguishes the temp files of successive persists within one process.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The largest snapshot file a warm start reads; a larger one cold-starts empty.
/// Saving is not capped, so an index past this size (roughly 350k 1024-d vectors)
/// is rebuilt on every open.
const MAX_SNAPSHOT_BYTES: u64 = 4 << 30;

#[cfg(test)]
thread_local! {
    /// How many interiors this thread has built, so a test can show a call built none.
    static EMPTY_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Why a warm start replays nothing.
#[derive(Debug, PartialEq)]
enum NoWarmStart {
    /// No snapshot file exists.
    Missing,
    /// The snapshot was written for another model or dimension.
    OtherEmbedder,
    /// The snapshot cannot be used whole, for the reason given.
    Unusable(String),
}

/// The entries of the snapshot at `path` written for `{model_id, dim}`, when the
/// file is at most `max_bytes`, parses, and every entry's vector is valid. One bad
/// entry discards the whole snapshot, so a warm start never replays part of one.
fn load_snapshot(
    path: &Path,
    model_id: &str,
    dim: usize,
    max_bytes: u64,
) -> std::result::Result<Vec<SnapEntry>, NoWarmStart> {
    let unreadable = |e: std::io::Error| NoWarmStart::Unusable(format!("unreadable: {e}"));
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(NoWarmStart::Missing),
        Err(e) => return Err(unreadable(e)),
    };
    let over =
        |len: u64| NoWarmStart::Unusable(format!("{len} bytes, over the {max_bytes}-byte cap"));
    let len = file.metadata().map_err(unreadable)?.len();
    if len > max_bytes {
        return Err(over(len));
    }
    // The cap bounds the bytes read too, for a file that grows after the check or
    // reports no length.
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    parse_snapshot_bytes(&bytes, model_id, dim, max_bytes)
}

/// The entries of the snapshot `bytes` written for `{model_id, dim}`, when they are at
/// most `max_bytes`, parse, and every entry's vector is valid, as [`load_snapshot`]
/// reads them from a file.
fn parse_snapshot_bytes(
    bytes: &[u8],
    model_id: &str,
    dim: usize,
    max_bytes: u64,
) -> std::result::Result<Vec<SnapEntry>, NoWarmStart> {
    let len = bytes.len() as u64;
    if len > max_bytes {
        return Err(NoWarmStart::Unusable(format!(
            "{len} bytes, over the {max_bytes}-byte cap"
        )));
    }
    let snap: Snapshot = serde_json::from_slice(bytes)
        .map_err(|e| NoWarmStart::Unusable(format!("corrupt: {e}")))?;
    if snap.model_id != model_id || snap.dim != dim {
        return Err(NoWarmStart::OtherEmbedder);
    }
    for e in &snap.entries {
        validate_vector(&e.vector, dim)
            .map_err(|err| NoWarmStart::Unusable(format!("entry {}: {err}", e.concept_id.0)))?;
    }
    Ok(snap.entries)
}

/// The smallest squared norm the cosine distance computes soundly: below it the
/// `f32` products underflow into subnormals, whose rounding pushes the cosine past 1
/// and trips the distance's sanity assertion.
const MIN_SQUARED_NORM: f64 = 1e-30;

/// Checks that `v` has `dim` components, each of whose square is finite in `f32`,
/// and a squared norm of at least [`MIN_SQUARED_NORM`]. The cosine distance
/// multiplies components in `f32` before widening, so a finite but huge component
/// (`1e38`) would overflow to infinity and a tiny one lose its precision; either way
/// the distance would panic. A zero vector has no cosine direction at all.
fn validate_vector(v: &[f32], dim: usize) -> Result<()> {
    if v.len() != dim {
        return Err(EpistemicError::Index(format!(
            "dimension mismatch: index dim {dim}, vector dim {}",
            v.len()
        )));
    }
    if let Some(i) = v.iter().position(|x| !(x * x).is_finite()) {
        return Err(EpistemicError::Index(format!(
            "vector component {i} is {}, outside the finite range the cosine distance needs",
            v[i]
        )));
    }
    let n2: f64 = v.iter().map(|&x| f64::from(x) * f64::from(x)).sum();
    if n2 == 0.0 {
        return Err(EpistemicError::Index(
            "vector has zero norm; cosine distance is undefined".into(),
        ));
    }
    if n2 < MIN_SQUARED_NORM {
        return Err(EpistemicError::Index(format!(
            "vector squared norm {n2:e} is too small for the cosine distance"
        )));
    }
    Ok(())
}

/// One live vector + its denormalized pre-filter.
struct LiveEntry {
    concept: ConceptId,
    meta: FilterMeta,
    vector: Vec<f32>,
}

/// The persisted snapshot: the header the rebuild path checks, plus every live
/// entry (sorted by concept-id so any reconstruction replays in an identical order
/// and yields an identical ANN graph → identical recall).
#[derive(Serialize, Deserialize)]
struct Snapshot {
    model_id: String,
    dim: usize,
    entries: Vec<SnapEntry>,
}

#[derive(Serialize, Deserialize)]
struct SnapEntry {
    concept_id: ConceptId,
    meta: FilterMeta,
    vector: Vec<f32>,
}

/// The mutable interior of an [`HnswIndex`], guarded by a single lock.
struct Inner {
    hnsw: Hnsw<'static, f32, DistCosine>,
    dim: usize,
    /// concept-id → its current live internal id.
    active: HashMap<ConceptId, usize>,
    /// live internal id → entry (stale/tombstoned ids are absent).
    entries: HashMap<usize, LiveEntry>,
    /// Monotonic internal-id allocator (never reused, so tombstones stay inert).
    next_id: usize,
}

impl Inner {
    fn fresh_hnsw() -> Hnsw<'static, f32, DistCosine> {
        Hnsw::new(
            params::M,
            params::MAX_ELEMENTS_HINT,
            params::MAX_LAYER,
            params::EF_CONSTRUCTION,
            DistCosine {},
        )
    }

    fn empty(dim: usize) -> Self {
        #[cfg(test)]
        EMPTY_BUILDS.with(|n| n.set(n.get() + 1));
        Self {
            hnsw: Self::fresh_hnsw(),
            dim,
            active: HashMap::new(),
            entries: HashMap::new(),
            next_id: 0,
        }
    }

    /// Inserts a vector under a freshly minted internal id, tombstoning any prior
    /// live id for the same concept.
    fn insert_entry(&mut self, concept: ConceptId, meta: FilterMeta, vector: Vec<f32>) {
        if let Some(old) = self.active.remove(&concept) {
            self.entries.remove(&old); // tombstone the superseded internal id
        }
        let id = self.next_id;
        self.next_id += 1;
        self.hnsw.insert((vector.as_slice(), id));
        self.active.insert(concept.clone(), id);
        self.entries.insert(
            id,
            LiveEntry {
                concept,
                meta,
                vector,
            },
        );
    }
}

/// Whether a handle writes its file, and the lock that makes it the file's one
/// writer when it holds one.
enum PersistMode {
    /// Saves without a lock: a standalone handle whose caller owns the file.
    Unlocked,
    /// Saves, holding the file's lock until the handle detaches or drops.
    Locked(#[expect(dead_code, reason = "held for its drop, which releases the lock")] IndexLock),
    /// Never writes the file.
    Detached,
}

/// An index's interior and its persist mode, under the one lock that orders
/// every save against a detach. A compaction or reset replaces `inner` only, so it
/// never drops the lock.
struct IndexState {
    inner: Inner,
    persist: PersistMode,
}

/// A native-Rust HNSW semantic index.
pub struct HnswIndex {
    state: RwLock<IndexState>,
    /// Immutable after construction — the embedder identity the index is bound to.
    /// Cached on the struct (not behind the lock) so `model_id(&self) -> &str` can
    /// hand back a borrow.
    model_id: String,
    /// Immutable after construction — the dimension every vector must have.
    dim: usize,
    path: PathBuf,
    /// Whether `set_searching_mode(true)` has already been toggled on the current
    /// `Inner.hnsw`. `hnsw_rs::Hnsw::search` takes `&self`, so once this is set,
    /// concurrent queries only need a READ lock; only the one-time toggle (which
    /// needs `&mut self`) takes the WRITE lock. Reset alongside `Inner` (see
    /// [`reset`](SemanticIndex::reset)) since a freshly built `Hnsw` starts with
    /// searching mode unset again.
    searching_mode_set: AtomicBool,
    /// Whether the persist mode is `Detached`, readable without the lock. Set
    /// under the write lock alongside the mode.
    detached: AtomicBool,
}

impl HnswIndex {
    /// Opens (or cold-starts) an index at `path` for an embedder identified by
    /// `model_id` producing `dim`-dimensional vectors.
    ///
    /// If a snapshot exists, its header matches `{model_id, dim}` and every entry's
    /// vector is valid, its live entries are replayed (a warm start). Otherwise —
    /// missing, oversized, unreadable or corrupt snapshot, an invalid entry, a
    /// dimension change, or a **model-id bump** — the index
    /// cold-starts **empty** under the new identity, and the writer's startup
    /// reconciliation refills it from the graph. The header is always
    /// adopted from the caller's `model_id`, so [`model_id`](SemanticIndex::model_id)
    /// matches the embedder after a bump.
    pub fn open(path: impl AsRef<Path>, model_id: &str, dim: usize) -> Result<Self> {
        Self::open_with(path.as_ref(), model_id, dim, PersistMode::Unlocked)
    }

    /// Opens as [`open`](Self::open) does, holding `lock`, the lock of the file at
    /// `path`, until the handle detaches or drops. Take the lock before opening, so
    /// the snapshot read is the last one its previous holder finished.
    pub fn open_locked(
        path: impl AsRef<Path>,
        model_id: &str,
        dim: usize,
        lock: IndexLock,
    ) -> Result<Self> {
        Self::open_with(path.as_ref(), model_id, dim, PersistMode::Locked(lock))
    }

    /// Opens as [`open`](Self::open) does a handle that never writes its file: its
    /// changes stay in memory.
    pub fn open_detached(path: impl AsRef<Path>, model_id: &str, dim: usize) -> Result<Self> {
        Self::open_with(path.as_ref(), model_id, dim, PersistMode::Detached)
    }

    fn open_with(path: &Path, model_id: &str, dim: usize, persist: PersistMode) -> Result<Self> {
        let path = path.to_path_buf();
        let mut inner = Inner::empty(dim);

        // Any snapshot not replayed whole opens empty; reconciliation refills it.
        match load_snapshot(&path, model_id, dim, MAX_SNAPSHOT_BYTES) {
            // Warm start: replay in the snapshot's (concept-id-sorted) order.
            Ok(entries) => {
                for e in entries {
                    inner.insert_entry(e.concept_id, e.meta, e.vector);
                }
            }
            Err(NoWarmStart::Missing | NoWarmStart::OtherEmbedder) => {}
            Err(NoWarmStart::Unusable(why)) => tracing::warn!(
                path = %path.display(),
                "semantic index: discarding the snapshot ({why}); it is rebuilt from the graph"
            ),
        }

        Ok(Self {
            detached: AtomicBool::new(matches!(persist, PersistMode::Detached)),
            state: RwLock::new(IndexState { inner, persist }),
            model_id: model_id.to_string(),
            dim,
            path,
            searching_mode_set: AtomicBool::new(false),
        })
    }

    /// Replays the snapshot `bytes` written for `{model_id, dim}` as a warm start
    /// would, and returns how many live entries it holds; `0` when the snapshot is
    /// rejected, without building an index. For fuzzing the snapshot reader: a
    /// replayed snapshot also runs one search, so the distance sees its vectors.
    #[doc(hidden)]
    pub fn replay_snapshot_bytes(
        bytes: &[u8],
        model_id: &str,
        dim: usize,
        max_bytes: u64,
    ) -> usize {
        let Ok(entries) = parse_snapshot_bytes(bytes, model_id, dim, max_bytes) else {
            return 0;
        };
        let mut inner = Inner::empty(dim);
        for e in entries {
            inner.insert_entry(e.concept_id, e.meta, e.vector);
        }
        if let Some(probe) = inner.entries.values().next().map(|e| e.vector.clone()) {
            inner.hnsw.set_searching_mode(true);
            // An entry exists, so the graph holds at least one point: k = 1 is in range.
            inner.hnsw.search(&probe, 1, params::EF_SEARCH);
        }
        inner.entries.len()
    }

    /// Stops this handle from writing its file: every later change stays in memory
    /// only. A persist already under way finishes before this returns, so once it
    /// does, removing the file removes it for good. For a handle whose file another
    /// handle owns or that is being deleted, such as an index evicted while runs
    /// still hold it. A lock the handle held is released before this returns.
    pub fn detach(&self) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.persist = PersistMode::Detached;
        self.detached.store(true, Ordering::Release);
    }

    /// Whether this handle never writes its file. Never waits on a save.
    pub fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    /// Holds the lock a persist holds, until the returned guard drops, so a test can
    /// keep a persist under way.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn hold_as_persist(&self) -> impl Sized + '_ {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Serializes the current live state to the configured path (atomic rename via a
    /// sibling temp file). A persist failure surfaces as [`EpistemicError::Index`]; the
    /// in-memory index stays correct, and the next startup reconciliation rewrites it.
    /// A [detached](Self::detach) index writes nothing. Every caller holds the
    /// write lock, which orders this check after a `detach`.
    fn persist(&self, state: &IndexState) -> Result<()> {
        if matches!(state.persist, PersistMode::Detached) {
            return Ok(());
        }
        let inner = &state.inner;
        let mut entries: Vec<SnapEntry> = inner
            .entries
            .values()
            .map(|e| SnapEntry {
                concept_id: e.concept.clone(),
                meta: e.meta.clone(),
                vector: e.vector.clone(),
            })
            .collect();
        entries.sort_by(|a, b| a.concept_id.0.cmp(&b.concept_id.0));
        let snap = Snapshot {
            model_id: self.model_id.clone(),
            dim: inner.dim,
            entries,
        };
        let bytes = serde_json::to_vec(&snap)
            .map_err(|e| EpistemicError::Index(format!("snapshot serialize: {e}")))?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| EpistemicError::Index(format!("mkdir index dir: {e}")))?;
        }
        // A temp name unique to this process and call, so two writers of one file
        // never share a temp file.
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .path
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = self
            .path
            .with_file_name(format!("{file_name}.{}.{n}.tmp", std::process::id()));
        std::fs::write(&tmp, &bytes).map_err(|e| {
            // A partial temp file is useless; leave nothing behind.
            let _ = std::fs::remove_file(&tmp);
            EpistemicError::Index(format!("write index tmp: {e}"))
        })?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            EpistemicError::Index(format!("rename index: {e}"))
        })?;
        Ok(())
    }

    /// The coarse, best-effort pre-filter (invariant 8): cheaply drops a candidate
    /// whose denormalized owner/visibility make it obviously out-of-scope for `pre`.
    /// Conservative on purpose — authoritative gating happens in TypeDB after the
    /// fetch, so this only rejects the clearly-private-of-another-owner case.
    fn passes_prefilter(entry: &LiveEntry, pre: &FilterMeta) -> bool {
        !(entry.meta.visibility == Visibility::Private && entry.meta.owner != pre.owner)
    }
}

impl SemanticIndex for HnswIndex {
    fn upsert(&self, id: ConceptId, v: &[f32], meta: FilterMeta) -> Result<()> {
        validate_vector(v, self.dim)?;
        let mut state = self
            .state
            .write()
            .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
        state.inner.insert_entry(id, meta, v.to_vec());
        self.persist(&state)
    }

    fn upsert_many(&self, items: Vec<(ConceptId, Vec<f32>, FilterMeta)>) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        // Every item is checked before the lock and the first insert, so a bad one
        // changes nothing and waits on no one.
        for (_, v, _) in &items {
            validate_vector(v, self.dim)?;
        }
        let mut state = self
            .state
            .write()
            .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
        for (id, v, meta) in items {
            state.inner.insert_entry(id, meta, v);
        }
        // A single persist for the whole batch — this is the whole point: a bulk
        // load of n vectors costs one snapshot rewrite, not n.
        self.persist(&state)
    }

    fn remove(&self, id: ConceptId) -> Result<()> {
        let mut state = self
            .state
            .write()
            .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
        if let Some(old) = state.inner.active.remove(&id) {
            state.inner.entries.remove(&old);
            self.persist(&state)?;
        }
        Ok(())
    }

    fn remove_many(&self, ids: Vec<ConceptId>) -> Result<()> {
        let mut state = self
            .state
            .write()
            .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
        let doomed: HashSet<ConceptId> = ids
            .into_iter()
            .filter(|id| state.inner.active.contains_key(id))
            .collect();
        if doomed.is_empty() {
            return Ok(());
        }
        // Compact: rebuild the ANN graph from the retained entries' stored vectors,
        // in concept-id order, so no tombstone outlives the call.
        let mut kept: Vec<LiveEntry> = std::mem::take(&mut state.inner.entries)
            .into_values()
            .filter(|e| !doomed.contains(&e.concept))
            .collect();
        kept.sort_by(|a, b| a.concept.0.cmp(&b.concept.0));
        let mut fresh = Inner::empty(state.inner.dim);
        for e in kept {
            fresh.insert_entry(e.concept, e.meta, e.vector);
        }
        state.inner = fresh;
        // The fresh `Hnsw` starts with searching mode unset again.
        self.searching_mode_set.store(false, Ordering::Release);
        self.persist(&state)
    }

    fn held(&self) -> Option<HashMap<ConceptId, FilterMeta>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Some(
            state
                .inner
                .entries
                .values()
                .map(|e| (e.concept.clone(), e.meta.clone()))
                .collect(),
        )
    }

    fn ids(&self) -> Option<HashSet<ConceptId>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Some(state.inner.active.keys().cloned().collect())
    }

    fn query(&self, v: &[f32], k: usize, pre: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        validate_vector(v, self.dim)?;
        // `set_searching_mode` needs `&mut self`; `search` only needs `&self`. Flip
        // the mode exactly once (briefly under the WRITE lock) so every other query
        // can proceed under a READ lock instead of serializing on one writer.
        if !self.searching_mode_set.load(Ordering::Acquire) {
            let mut state = self
                .state
                .write()
                .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
            state.inner.hnsw.set_searching_mode(true);
            self.searching_mode_set.store(true, Ordering::Release);
        }

        let state = self
            .state
            .read()
            .map_err(|_| EpistemicError::Index("index lock poisoned".into()))?;
        if state.inner.entries.is_empty() || k == 0 {
            return Ok(Vec::new());
        }
        // Over-search to absorb tombstoned ids the ANN graph still returns, capped
        // at the total inserted points (includes tombstones, not just live ones).
        let nb_point = state.inner.hnsw.get_nb_point();
        let knbn = k.saturating_mul(2).max(k).min(nb_point.max(1));
        let neighbours: Vec<Neighbour> = state.inner.hnsw.search(v, knbn, params::EF_SEARCH);

        let mut out: Vec<(ConceptId, f32)> = Vec::new();
        let mut seen: HashSet<ConceptId> = HashSet::new();
        for n in neighbours {
            let Some(entry) = state.inner.entries.get(&n.d_id) else {
                continue; // tombstoned / stale internal id
            };
            if !Self::passes_prefilter(entry, pre) {
                continue;
            }
            if !seen.insert(entry.concept.clone()) {
                continue;
            }
            // DistCosine yields (1 - cosine); similarity is the cosine.
            let similarity = 1.0 - n.distance;
            out.push((entry.concept.clone(), similarity));
            if out.len() >= k {
                break;
            }
        }
        Ok(out)
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn len(&self) -> usize {
        self.state
            .read()
            .map(|state| state.inner.entries.len())
            .unwrap_or(0)
    }

    fn reset(&self) {
        if let Ok(mut state) = self.state.write() {
            let dim = state.inner.dim;
            state.inner = Inner::empty(dim);
            // The fresh `Hnsw` starts with searching mode unset again, so the next
            // `query` must re-toggle it.
            self.searching_mode_set.store(false, Ordering::Relaxed);
            // Persist the now-empty state so a crash mid-rebuild doesn't leave a
            // stale snapshot on disk. Best-effort: ignore a persist error here.
            let _ = self.persist(&state);
        }
    }
}

/// The disabled-accelerator index: every `query` returns empty so `recall` falls
/// back to the non-vector path, and writes are inert. Provided so the trait seam
/// stays swappable even with no backend. `gecko-bin` wires the
/// no-index writer directly when the accelerator is off, but this exists for the
/// contract and for callers that prefer an explicit no-op index.
#[derive(Default)]
pub struct NoopIndex;

impl SemanticIndex for NoopIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(Vec::new())
    }
    fn model_id(&self) -> &str {
        "noop"
    }
    fn len(&self) -> usize {
        0
    }
    fn reset(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_extension_api::{ActorId, BeliefState};
    use std::sync::Arc;

    fn meta(owner: &str, vis: Visibility) -> FilterMeta {
        FilterMeta {
            owner: ActorId::new(owner),
            visibility: vis,
            belief_state: BeliefState::Asserted,
            valid_from: chrono::Utc::now(),
        }
    }

    fn tmp_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("gecko-hnsw-{tag}-{nanos}.hnsw"))
    }

    // Two clearly-separated unit directions in 4-D.
    fn v_a() -> Vec<f32> {
        vec![1.0, 0.0, 0.0, 0.0]
    }
    fn v_b() -> Vec<f32> {
        vec![0.0, 1.0, 0.0, 0.0]
    }

    /// The bytes of a snapshot holding `ids` (each upserted along `v_a`), written by an
    /// unlocked handle.
    fn snapshot_bytes(tag: &str, ids: &[&str]) -> (PathBuf, Vec<u8>) {
        let path = tmp_path(tag);
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        for id in ids {
            idx.upsert(ConceptId::new(*id), &v_a(), meta("u", Visibility::Private))
                .unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    }

    #[test]
    fn replay_agrees_with_open_detached() {
        let (path, bytes) = snapshot_bytes("replay", &["mem/bel/a", "mem/bel/b", "mem/bel/c"]);
        let replayed = HnswIndex::replay_snapshot_bytes(&bytes, "m@4", 4, MAX_SNAPSHOT_BYTES);
        assert_eq!(replayed, 3);
        let opened = HnswIndex::open_detached(&path, "m@4", 4).unwrap();
        assert_eq!(replayed, opened.len());
    }

    #[test]
    fn replay_rejects_a_truncated_snapshot_without_building() {
        let (_, bytes) = snapshot_bytes("replay-trunc", &["mem/bel/a", "mem/bel/b"]);
        let before = EMPTY_BUILDS.with(|n| n.get());
        let replayed = HnswIndex::replay_snapshot_bytes(
            &bytes[..bytes.len() / 2],
            "m@4",
            4,
            MAX_SNAPSHOT_BYTES,
        );
        assert_eq!(replayed, 0);
        assert_eq!(EMPTY_BUILDS.with(|n| n.get()), before, "no index was built");
    }

    #[test]
    fn replay_rejects_another_dim_without_building() {
        let (_, bytes) = snapshot_bytes("replay-dim", &["mem/bel/a"]);
        let before = EMPTY_BUILDS.with(|n| n.get());
        assert_eq!(
            HnswIndex::replay_snapshot_bytes(&bytes, "m@4", 5, MAX_SNAPSHOT_BYTES),
            0
        );
        assert_eq!(EMPTY_BUILDS.with(|n| n.get()), before, "no index was built");
    }

    /// Regression: a snapshot written for another model is rejected without building.
    #[test]
    fn replay_rejects_another_model_without_building() {
        let (_, bytes) = snapshot_bytes("replay-model", &["mem/bel/a"]);
        let before = EMPTY_BUILDS.with(|n| n.get());
        assert_eq!(
            HnswIndex::replay_snapshot_bytes(&bytes, "other@4", 4, MAX_SNAPSHOT_BYTES),
            0
        );
        assert_eq!(EMPTY_BUILDS.with(|n| n.get()), before, "no index was built");
    }

    #[test]
    fn replay_of_an_empty_snapshot_runs_no_search() {
        let path = tmp_path("replay-empty");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(
            ConceptId::new("mem/bel/a"),
            &v_a(),
            meta("u", Visibility::Private),
        )
        .unwrap();
        idx.remove(ConceptId::new("mem/bel/a")).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            HnswIndex::replay_snapshot_bytes(&bytes, "m@4", 4, MAX_SNAPSHOT_BYTES),
            0
        );
    }

    #[test]
    fn upsert_then_query_returns_nearest() {
        let path = tmp_path("nearest");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(
            ConceptId::new("mem/bel/a"),
            &v_a(),
            meta("u", Visibility::Private),
        )
        .unwrap();
        idx.upsert(
            ConceptId::new("mem/bel/b"),
            &v_b(),
            meta("u", Visibility::Private),
        )
        .unwrap();
        let res = idx
            .query(&[0.9, 0.1, 0.0, 0.0], 2, &meta("u", Visibility::Private))
            .unwrap();
        assert_eq!(res[0].0, ConceptId::new("mem/bel/a"), "nearest is a");
        assert_eq!(idx.len(), 2);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn upsert_replaces_the_vector_for_a_concept() {
        let path = tmp_path("replace");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        let id = ConceptId::new("mem/bel/x");
        idx.upsert(id.clone(), &v_a(), meta("u", Visibility::Private))
            .unwrap();
        // Re-upsert same concept with a different vector.
        idx.upsert(id.clone(), &v_b(), meta("u", Visibility::Private))
            .unwrap();
        assert_eq!(idx.len(), 1, "still one live vector for the concept");
        let res = idx
            .query(&v_b(), 1, &meta("u", Visibility::Private))
            .unwrap();
        assert_eq!(res[0].0, id);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn remove_tombstones_the_vector() {
        let path = tmp_path("remove");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        let id = ConceptId::new("mem/bel/gone");
        idx.upsert(id.clone(), &v_a(), meta("u", Visibility::Private))
            .unwrap();
        idx.remove(id.clone()).unwrap();
        assert_eq!(idx.len(), 0);
        let res = idx
            .query(&v_a(), 5, &meta("u", Visibility::Private))
            .unwrap();
        assert!(
            !res.iter().any(|(c, _)| c == &id),
            "removed id never returned"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn dimension_mismatch_is_rejected() {
        let path = tmp_path("dim");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        let err = idx
            .upsert(
                ConceptId::new("x"),
                &[1.0, 2.0],
                meta("u", Visibility::Private),
            )
            .unwrap_err();
        assert!(matches!(err, EpistemicError::Index(_)));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn warm_start_reloads_from_snapshot() {
        let path = tmp_path("warm");
        {
            let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
            idx.upsert(
                ConceptId::new("mem/bel/a"),
                &v_a(),
                meta("u", Visibility::Private),
            )
            .unwrap();
            idx.upsert(
                ConceptId::new("mem/bel/b"),
                &v_b(),
                meta("u", Visibility::Private),
            )
            .unwrap();
        }
        // Re-open: the snapshot header matches ⇒ warm start, non-empty.
        let idx2 = HnswIndex::open(&path, "m@4", 4).unwrap();
        assert_eq!(idx2.len(), 2, "warm start replays the snapshot");
        let res = idx2
            .query(&v_a(), 1, &meta("u", Visibility::Private))
            .unwrap();
        assert_eq!(res[0].0, ConceptId::new("mem/bel/a"));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn model_id_bump_cold_starts_empty_for_rebuild() {
        let path = tmp_path("bump");
        {
            let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
            idx.upsert(
                ConceptId::new("mem/bel/a"),
                &v_a(),
                meta("u", Visibility::Private),
            )
            .unwrap();
        }
        // Re-open under a NEW model-id ⇒ header mismatch ⇒ empty (rebuild due).
        let idx2 = HnswIndex::open(&path, "m2@4", 4).unwrap();
        assert!(idx2.is_empty(), "model-id bump forces a rebuild");
        assert_eq!(idx2.model_id(), "m2@4", "adopts the new embedder identity");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn corrupt_file_cold_starts_empty() {
        let path = tmp_path("corrupt");
        std::fs::write(&path, b"not json at all").unwrap();
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        assert!(
            idx.is_empty(),
            "a corrupt snapshot is treated as rebuild-due"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn prefilter_drops_other_owners_private_vectors() {
        let path = tmp_path("prefilter");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(
            ConceptId::new("mem/bel/mine"),
            &v_a(),
            meta("me", Visibility::Private),
        )
        .unwrap();
        idx.upsert(
            ConceptId::new("mem/bel/theirs"),
            &v_a(),
            meta("them", Visibility::Private),
        )
        .unwrap();
        let res = idx
            .query(&v_a(), 5, &meta("me", Visibility::Private))
            .unwrap();
        assert!(res.iter().any(|(c, _)| c.0 == "mem/bel/mine"));
        assert!(
            !res.iter().any(|(c, _)| c.0 == "mem/bel/theirs"),
            "another owner's private vector is coarse-filtered out"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn noop_index_always_empty() {
        let n = NoopIndex;
        assert!(n.is_empty());
        assert_eq!(
            n.query(&[1.0], 5, &meta("u", Visibility::Private)).unwrap(),
            vec![]
        );
    }

    /// A distinct unit-ish 4-D vector per index `i`.
    fn v_i(i: usize) -> Vec<f32> {
        let t = i as f32 * 0.1;
        vec![t.cos(), t.sin(), 0.1 * (i % 3) as f32, 0.05]
    }

    fn cid(i: usize) -> ConceptId {
        ConceptId::new(format!("mem/bel/{i:03}"))
    }

    #[test]
    fn ids_lists_the_live_ids() {
        let path = tmp_path("ids");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        for i in 0..3 {
            idx.upsert(cid(i), &v_i(i), meta("u", Visibility::Private))
                .unwrap();
        }
        idx.remove(cid(1)).unwrap();
        assert_eq!(idx.ids(), Some(HashSet::from([cid(0), cid(2)])));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn remove_many_compacts_and_persists() {
        let path = tmp_path("remove-many");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        let items = (0..50)
            .map(|i| (cid(i), v_i(i), meta("u", Visibility::Private)))
            .collect();
        idx.upsert_many(items).unwrap();
        idx.query(&v_i(0), 3, &meta("u", Visibility::Private))
            .unwrap();
        // Remove the cluster around the query point: without compaction, the
        // over-search would surface only tombstones and miss the retained ids.
        idx.remove_many((5..50).map(cid).collect()).unwrap();
        assert_eq!(idx.len(), 5);
        let kept: HashSet<ConceptId> = (0..5).map(cid).collect();
        let hits: HashSet<ConceptId> = idx
            .query(&v_i(47), 5, &meta("u", Visibility::Private))
            .unwrap()
            .into_iter()
            .map(|(c, _)| c)
            .collect();
        assert_eq!(
            hits, kept,
            "every retained id is reachable after compaction"
        );
        let reopened = HnswIndex::open(&path, "m@4", 4).unwrap();
        assert_eq!(reopened.ids(), Some(kept));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn remove_many_to_empty_persists_the_empty_state() {
        let path = tmp_path("remove-all");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        for i in 0..3 {
            idx.upsert(cid(i), &v_i(i), meta("u", Visibility::Private))
                .unwrap();
        }
        idx.remove_many((0..3).map(cid).collect()).unwrap();
        let reopened = HnswIndex::open(&path, "m@4", 4).unwrap();
        assert_eq!(reopened.ids(), Some(HashSet::new()));
        assert!(reopened.is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn remove_many_of_unknown_ids_is_a_no_op() {
        let path = tmp_path("remove-unknown");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        idx.remove_many(vec![cid(9)]).unwrap();
        assert!(!path.exists(), "removing unknown ids writes nothing");
        assert_eq!(idx.len(), 1);
    }

    #[test]
    fn two_handles_on_one_path_persist_valid_json() {
        let path = tmp_path("two-handles");
        let a = std::sync::Arc::new(HnswIndex::open(&path, "m@4", 4).unwrap());
        let b = std::sync::Arc::new(HnswIndex::open(&path, "m@4", 4).unwrap());
        let spawn = |idx: std::sync::Arc<HnswIndex>, base: usize| {
            std::thread::spawn(move || {
                (0..50)
                    .map(|i| idx.upsert(cid(base + i), &v_i(i), meta("u", Visibility::Private)))
                    .filter(|r| r.is_err())
                    .count()
            })
        };
        let (ta, tb) = (spawn(a, 0), spawn(b, 100));
        let failures = ta.join().unwrap() + tb.join().unwrap();
        assert_eq!(failures, 0, "every upsert persisted");
        let bytes = std::fs::read(&path).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("valid snapshot JSON");
        let dir = path.parent().unwrap();
        let stem = path.file_name().unwrap().to_string_lossy().into_owned();
        let leftovers = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(&stem) && n.ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0, "no temp file is left behind");
        std::fs::remove_file(&path).ok();
    }

    /// A detached handle keeps serving from memory but never writes its file
    /// again, so a removed index file stays removed.
    #[test]
    fn a_detached_index_never_persists() {
        let path = tmp_path("detached");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        assert!(path.exists());
        idx.detach();
        std::fs::remove_file(&path).unwrap();

        idx.upsert(cid(1), &v_i(1), meta("u", Visibility::Private))
            .unwrap();
        idx.upsert_many(vec![(cid(2), v_i(2), meta("u", Visibility::Private))])
            .unwrap();
        idx.remove(cid(0)).unwrap();
        idx.remove_many(vec![cid(1)]).unwrap();
        idx.reset();
        idx.upsert(cid(3), &v_i(3), meta("u", Visibility::Private))
            .unwrap();
        assert!(!path.exists(), "a detached index wrote its file");
        assert_eq!(idx.ids(), Some(HashSet::from([cid(3)])));
        let dir = path.parent().unwrap();
        let stem = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            !std::fs::read_dir(dir).unwrap().flatten().any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(&stem) && n.ends_with(".tmp")
            }),
            "a detached index wrote a temp file"
        );
    }

    fn lock_at(path: &Path) -> crate::IndexLock {
        match crate::IndexLock::try_acquire(&crate::index_lock_path(path)).unwrap() {
            crate::LockAttempt::Acquired(l) => l,
            crate::LockAttempt::Contended => panic!("contended"),
        }
    }

    fn contended(path: &Path) -> bool {
        matches!(
            crate::IndexLock::try_acquire(&crate::index_lock_path(path)).unwrap(),
            crate::LockAttempt::Contended
        )
    }

    #[test]
    fn a_locked_index_saves_and_holds_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = HnswIndex::open_locked(&path, "m@4", 4, lock_at(&path)).unwrap();
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        assert!(path.exists());
        assert!(contended(&path));
        assert!(!idx.is_detached());
    }

    #[test]
    fn detaching_a_locked_index_releases_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = HnswIndex::open_locked(&path, "m@4", 4, lock_at(&path)).unwrap();
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        idx.detach();
        assert!(idx.is_detached());
        assert!(!contended(&path), "the lock is free after a detach");
        idx.upsert(cid(1), &v_i(1), meta("u", Visibility::Private))
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn an_index_opened_detached_never_saves() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = HnswIndex::open_detached(&path, "m@4", 4).unwrap();
        assert!(idx.is_detached());
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn compaction_and_reset_keep_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = HnswIndex::open_locked(&path, "m@4", 4, lock_at(&path)).unwrap();
        for i in 0..2 {
            idx.upsert(cid(i), &v_i(i), meta("u", Visibility::Private))
                .unwrap();
        }
        idx.remove_many(vec![cid(0)]).unwrap();
        idx.reset();
        assert!(contended(&path), "compaction and reset keep the lock");
        std::fs::remove_file(&path).unwrap();
        idx.upsert(cid(3), &v_i(3), meta("u", Visibility::Private))
            .unwrap();
        assert!(path.exists(), "the index still saves");
    }

    #[test]
    fn the_lock_lives_as_long_as_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = Arc::new(HnswIndex::open_locked(&path, "m@4", 4, lock_at(&path)).unwrap());
        let clone = Arc::clone(&idx);
        drop(idx);
        assert!(contended(&path), "a live clone keeps the lock");
        drop(clone);
        assert!(!contended(&path), "the last drop releases it");
    }

    #[test]
    fn a_locked_open_reads_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        HnswIndex::open(&path, "m@4", 4)
            .unwrap()
            .upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        let idx = HnswIndex::open_locked(&path, "m@4", 4, lock_at(&path)).unwrap();
        assert_eq!(idx.len(), 1);
    }

    /// Writes a snapshot holding `vectors` for `m@4`, one entry each.
    fn write_snapshot(path: &Path, vectors: &[&str]) {
        let entries: Vec<String> = vectors
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let meta = serde_json::to_string(&meta("u", Visibility::Private)).unwrap();
                format!(r#"{{"concept_id":"mem/bel/{i}","meta":{meta},"vector":{v}}}"#)
            })
            .collect();
        let snap = format!(
            r#"{{"model_id":"m@4","dim":4,"entries":[{}]}}"#,
            entries.join(",")
        );
        std::fs::write(path, snap).unwrap();
    }

    #[test]
    fn a_snapshot_with_an_invalid_entry_cold_starts_empty() {
        for bad in [
            "[1.0,0.0,0.0]",
            "[1e38,0.0,0.0,0.0]",
            "[4.57e-23,4.57e-23,4.57e-23,4.57e-23]",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("d.hnsw");
            write_snapshot(&path, &["[1.0,0.0,0.0,0.0]", bad]);
            let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
            assert!(idx.is_empty(), "{bad} opened a partial index");
            let res = idx.query(&v_a(), 5, &meta("u", Visibility::Private));
            assert_eq!(res.unwrap(), vec![], "{bad}");
        }
    }

    #[test]
    fn a_valid_snapshot_written_by_hand_warm_starts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        write_snapshot(&path, &["[1.0,0.0,0.0,0.0]", "[0.0,1.0,0.0,0.0]"]);
        assert_eq!(HnswIndex::open(&path, "m@4", 4).unwrap().len(), 2);
    }

    #[test]
    fn an_invalid_vector_is_refused_everywhere() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        let idx = HnswIndex::open(&path, "m@4", 4).unwrap();
        idx.upsert(cid(0), &v_i(0), meta("u", Visibility::Private))
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let bad: [Vec<f32>; 5] = [
            vec![1.0, 0.0],
            vec![f32::NAN, 0.0, 0.0, 0.0],
            vec![f32::INFINITY, 0.0, 0.0, 0.0],
            vec![1e38, 0.0, 0.0, 0.0],
            vec![4.57e-23; 4],
        ];
        for v in &bad {
            let pre = meta("u", Visibility::Private);
            assert!(matches!(
                idx.upsert(cid(1), v, pre.clone()),
                Err(EpistemicError::Index(_))
            ));
            assert!(matches!(
                idx.query(v, 3, &pre),
                Err(EpistemicError::Index(_))
            ));
            // One bad item fails the whole batch before anything changes.
            let batch = vec![(cid(2), v_i(2), pre.clone()), (cid(3), v.clone(), pre)];
            assert!(matches!(
                idx.upsert_many(batch),
                Err(EpistemicError::Index(_))
            ));
        }
        assert_eq!(idx.ids(), Some(HashSet::from([cid(0)])));
        assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was saved");
    }

    /// A zero vector has no cosine direction, so the index refuses it on every
    /// path, as TypeDB 3.16 refuses a zero-norm query vector (`COR33`).
    #[test]
    fn a_zero_vector_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let idx = HnswIndex::open(dir.path().join("d.hnsw"), "m@4", 4).unwrap();
        let pre = meta("u", Visibility::Private);
        assert!(matches!(
            idx.upsert(cid(0), &[0.0; 4], pre.clone()),
            Err(EpistemicError::Index(_))
        ));
        assert!(matches!(
            idx.upsert_many(vec![(cid(1), vec![0.0; 4], pre.clone())]),
            Err(EpistemicError::Index(_))
        ));
        assert!(matches!(
            idx.query(&[0.0; 4], 2, &pre),
            Err(EpistemicError::Index(_))
        ));
        assert_eq!(idx.ids(), Some(HashSet::new()));
    }

    #[test]
    fn a_snapshot_over_the_cap_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw");
        write_snapshot(&path, &["[1.0,0.0,0.0,0.0]"]);
        let len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(load_snapshot(&path, "m@4", 4, len).unwrap().len(), 1);
        assert!(matches!(
            load_snapshot(&path, "m@4", 4, len - 1),
            Err(NoWarmStart::Unusable(_))
        ));
        assert_eq!(
            load_snapshot(&path, "m2@4", 4, len).err(),
            Some(NoWarmStart::OtherEmbedder)
        );
        assert_eq!(
            load_snapshot(&dir.path().join("absent.hnsw"), "m@4", 4, len).err(),
            Some(NoWarmStart::Missing)
        );
    }

    #[test]
    fn held_lists_each_live_id_with_its_pre_filter() {
        let dir = tempfile::tempdir().unwrap();
        let idx = HnswIndex::open(dir.path().join("d.hnsw"), "m@4", 4).unwrap();
        let (mine, theirs) = (
            meta("me", Visibility::Private),
            meta("them", Visibility::Team),
        );
        idx.upsert(cid(0), &v_i(0), mine.clone()).unwrap();
        idx.upsert(cid(1), &v_i(1), mine).unwrap();
        idx.upsert(cid(1), &v_i(1), theirs.clone()).unwrap();
        idx.remove(cid(0)).unwrap();
        assert_eq!(idx.held(), Some(HashMap::from([(cid(1), theirs)])));
    }

    #[test]
    fn noop_index_ids_is_none() {
        assert_eq!(NoopIndex.ids(), None);
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use gecko_extension_api::{ActorId, BeliefState};
    use proptest::prelude::*;

    pub(super) const DIM: usize = 4;

    /// A vector the index accepts: finite components and a non-zero norm.
    pub(super) fn valid_vector() -> impl Strategy<Value = Vec<f32>> {
        proptest::collection::vec(-4.0f32..4.0, DIM).prop_filter("a non-zero norm", |v| {
            v.iter().map(|&x| f64::from(x) * f64::from(x)).sum::<f64>() >= 1e-30
        })
    }

    /// A vector the index refuses: the wrong length, a non-finite component, a
    /// component whose square overflows `f32`, a zero vector, or a squared norm
    /// below the floor.
    pub(super) fn invalid_vector() -> impl Strategy<Value = Vec<f32>> {
        prop_oneof![
            Just(vec![1.0; DIM - 1]),
            Just(vec![1.0; DIM + 1]),
            Just(vec![f32::NAN, 0.0, 0.0, 0.0]),
            Just(vec![0.0, f32::INFINITY, 0.0, 0.0]),
            Just(vec![1e38, 0.0, 0.0, 0.0]),
            Just(vec![1e-20; DIM]),
            Just(vec![0.0; DIM]),
        ]
    }

    fn vector() -> impl Strategy<Value = Vec<f32>> {
        prop_oneof![9 => valid_vector(), 1 => invalid_vector()]
    }

    pub(super) fn id() -> impl Strategy<Value = ConceptId> {
        (0u8..8).prop_map(|i| ConceptId(format!("mem/bel/{i}")))
    }

    pub(super) fn meta() -> impl Strategy<Value = FilterMeta> {
        (
            0u8..2,
            proptest::sample::select(Visibility::ALL.to_vec()),
            proptest::sample::select(BeliefState::ALL.to_vec()),
        )
            .prop_map(|(owner, visibility, belief_state)| FilterMeta {
                owner: ActorId::new(format!("actor-{owner}")),
                visibility,
                belief_state,
                valid_from: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            })
    }

    #[derive(Debug, Clone)]
    pub(super) enum Op {
        Upsert(ConceptId, Vec<f32>, FilterMeta),
        UpsertMany(Vec<(ConceptId, Vec<f32>, FilterMeta)>),
        Remove(ConceptId),
        RemoveMany(Vec<ConceptId>),
        Query(Vec<f32>, usize, FilterMeta),
        Reset,
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            6 => (id(), vector(), meta()).prop_map(|(i, v, m)| Op::Upsert(i, v, m)),
            3 => proptest::collection::vec((id(), vector(), meta()), 0..5).prop_map(Op::UpsertMany),
            3 => id().prop_map(Op::Remove),
            2 => proptest::collection::vec(id(), 0..4).prop_map(Op::RemoveMany),
            4 => (vector(), 0usize..6, meta()).prop_map(|(v, k, m)| Op::Query(v, k, m)),
            1 => Just(Op::Reset),
        ]
    }

    pub(super) type Model = HashMap<ConceptId, (Vec<f32>, FilterMeta)>;

    /// The stated rule for a vector the index takes: `DIM` components, each of a
    /// finite square, and a squared norm of at least 1e-30.
    fn valid(v: &[f32]) -> bool {
        let n2: f64 = v.iter().map(|&x| f64::from(x) * f64::from(x)).sum();
        v.len() == DIM && v.iter().all(|x| (x * x).is_finite()) && n2 >= 1e-30
    }

    /// Every live entry the index holds, with its stored vector and pre-filter.
    fn stored(index: &HnswIndex) -> Model {
        let state = index.state.read().unwrap_or_else(|e| e.into_inner());
        let inner = &state.inner;
        inner
            .active
            .iter()
            .map(|(id, internal)| {
                let e = &inner.entries[internal];
                assert_eq!(&e.concept, id, "an active id maps to another entry");
                (id.clone(), (e.vector.clone(), e.meta.clone()))
            })
            .collect()
    }

    /// Applies `op` to both, asserting the index's answer against the model's.
    pub(super) fn step(
        index: &HnswIndex,
        model: &mut Model,
        op: Op,
    ) -> std::result::Result<(), TestCaseError> {
        match op {
            Op::Upsert(id, v, m) => {
                let got = index.upsert(id.clone(), &v, m.clone());
                prop_assert_eq!(got.is_ok(), valid(&v), "upsert {:?}", v);
                if valid(&v) {
                    model.insert(id, (v, m));
                }
            }
            Op::UpsertMany(items) => {
                let all_valid = items.iter().all(|(_, v, _)| valid(v));
                let got = index.upsert_many(items.clone());
                prop_assert_eq!(got.is_ok(), all_valid);
                if all_valid {
                    for (id, v, m) in items {
                        model.insert(id, (v, m));
                    }
                }
            }
            Op::Remove(id) => {
                prop_assert!(index.remove(id.clone()).is_ok());
                model.remove(&id);
            }
            Op::RemoveMany(ids) => {
                prop_assert!(index.remove_many(ids.clone()).is_ok());
                for id in ids {
                    model.remove(&id);
                }
            }
            Op::Query(v, k, pre) => {
                let got = index.query(&v, k, &pre);
                prop_assert_eq!(got.is_ok(), valid(&v), "query {:?}", v);
                let Ok(hits) = got else { return Ok(()) };
                prop_assert!(hits.len() <= k);
                let mut seen = HashSet::new();
                for (id, sim) in &hits {
                    prop_assert!(seen.insert(id.clone()), "duplicate hit {:?}", id);
                    let held = model.get(id);
                    prop_assert!(held.is_some(), "hit {:?} is not live", id);
                    let (_, m) = held.unwrap();
                    prop_assert!(
                        !(m.visibility == Visibility::Private && m.owner != pre.owner),
                        "hit {:?} fails the prefilter",
                        id
                    );
                    prop_assert!(sim.is_finite(), "similarity {} for {:?}", sim, id);
                }
            }
            Op::Reset => {
                index.reset();
                model.clear();
            }
        }
        prop_assert_eq!(index.len(), model.len());
        prop_assert_eq!(
            index.ids().unwrap(),
            model.keys().cloned().collect::<HashSet<_>>()
        );
        prop_assert_eq!(
            index.held().unwrap(),
            model
                .iter()
                .map(|(id, (_, m))| (id.clone(), m.clone()))
                .collect::<HashMap<_, _>>()
        );
        prop_assert_eq!(&stored(index), &*model);
        Ok(())
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(64))]

        #[test]
        fn index_matches_a_map_model(ops in proptest::collection::vec(op(), 0..=40)) {
            let dir = tempfile::tempdir().unwrap();
            let index = HnswIndex::open_detached(dir.path().join("i.hnsw"), "m", DIM).unwrap();
            let mut model = Model::new();
            for op in ops {
                step(&index, &mut model, op)?;
            }
        }

        #[test]
        fn reopen_restores_the_model(
            ops in proptest::collection::vec(
                prop_oneof![
                    3 => (id(), valid_vector(), meta()).prop_map(|(i, v, m)| Op::Upsert(i, v, m)),
                    1 => id().prop_map(Op::Remove),
                ],
                0..=15,
            )
        ) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("i.hnsw");
            let mut model = Model::new();
            {
                let index = HnswIndex::open(&path, "m", DIM).unwrap();
                for op in ops {
                    step(&index, &mut model, op)?;
                }
            }
            let reopened = HnswIndex::open(&path, "m", DIM).unwrap();
            prop_assert_eq!(stored(&reopened), model);
        }
    }

    /// One generated index entry.
    type Item = (ConceptId, Vec<f32>, FilterMeta);

    /// How a generated snapshot file departs from a sound one.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Flaw {
        None,
        Truncated,
        WrongDim,
        WrongModel,
        BadEntry,
        BadEntryAndWrongDim,
    }

    fn snapshot_file() -> impl Strategy<Value = (Vec<Item>, Flaw, usize)> {
        (
            proptest::collection::vec((id(), valid_vector(), meta()), 0..4),
            proptest::sample::select(vec![
                Flaw::None,
                Flaw::Truncated,
                Flaw::WrongDim,
                Flaw::WrongModel,
                Flaw::BadEntry,
                Flaw::BadEntryAndWrongDim,
            ]),
            0usize..2,
        )
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(16))]

        #[test]
        fn load_snapshot_accepts_only_sound_snapshots(
            (entries, flaw, bad) in snapshot_file(),
            cap_below in any::<bool>(),
        ) {
            let mut entries: Vec<SnapEntry> = entries
                .into_iter()
                .map(|(concept_id, vector, meta)| SnapEntry { concept_id, meta, vector })
                .collect();
            if matches!(flaw, Flaw::BadEntry | Flaw::BadEntryAndWrongDim) {
                let vector = if bad == 0 { vec![1e38, 0.0, 0.0, 0.0] } else { vec![1e-20; DIM] };
                entries.push(SnapEntry {
                    concept_id: ConceptId("mem/bel/bad".into()),
                    meta: FilterMeta {
                        owner: gecko_extension_api::ActorId::new("a"),
                        visibility: Visibility::Shared,
                        belief_state: gecko_extension_api::BeliefState::Asserted,
                        valid_from: chrono::DateTime::from_timestamp(0, 0).unwrap(),
                    },
                    vector,
                });
            }
            let snap = Snapshot {
                model_id: if flaw == Flaw::WrongModel { "other".into() } else { "m".into() },
                dim: if matches!(flaw, Flaw::WrongDim | Flaw::BadEntryAndWrongDim) { DIM + 1 } else { DIM },
                entries,
            };
            let mut bytes = serde_json::to_vec(&snap).unwrap();
            if flaw == Flaw::Truncated {
                bytes.truncate(bytes.len() - 1);
            }
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("i.hnsw");
            std::fs::write(&path, &bytes).unwrap();
            let len = bytes.len() as u64;
            let cap = if cap_below { len - 1 } else { len };

            let got = load_snapshot(&path, "m", DIM, cap);
            let entry = |e: &SnapEntry| (e.concept_id.clone(), e.meta.clone(), e.vector.clone());
            let parsed = parse_snapshot_bytes(&bytes, "m", DIM, cap);
            match (&got, &parsed) {
                (Ok(a), Ok(b)) => prop_assert_eq!(
                    a.iter().map(entry).collect::<Vec<_>>(),
                    b.iter().map(entry).collect::<Vec<_>>()
                ),
                (Err(a), Err(b)) => prop_assert_eq!(a, b),
                _ => prop_assert!(false, "load and parse disagree"),
            }
            match (cap_below, flaw, &got) {
                (true, _, Err(NoWarmStart::Unusable(why))) => {
                    prop_assert!(why.contains("cap"), "{}", why)
                }
                (false, Flaw::Truncated, Err(NoWarmStart::Unusable(why))) => {
                    prop_assert!(why.contains("corrupt"), "{}", why)
                }
                (false, Flaw::WrongDim | Flaw::WrongModel | Flaw::BadEntryAndWrongDim, Err(NoWarmStart::OtherEmbedder)) => {}
                (false, Flaw::BadEntry, Err(NoWarmStart::Unusable(why))) => {
                    prop_assert!(why.contains("mem/bel/bad"), "{}", why)
                }
                (false, Flaw::None, Ok(loaded)) => {
                    let entry = |e: &SnapEntry| (e.concept_id.clone(), e.meta.clone(), e.vector.clone());
                    let got: Vec<_> = loaded.iter().map(entry).collect();
                    let want: Vec<_> = snap.entries.iter().map(entry).collect();
                    prop_assert_eq!(got, want);
                }
                _ => prop_assert!(false, "cap_below={} {:?}: got {:?}", cap_below, flaw, got.map(|e| e.len())),
            }

            if flaw != Flaw::None {
                let opened = HnswIndex::open_detached(&path, "m", DIM).unwrap();
                prop_assert_eq!(opened.len(), 0, "{:?} opens empty", flaw);
            }
        }
    }
}
