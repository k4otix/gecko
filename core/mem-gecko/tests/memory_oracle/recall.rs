//! Recall checks, run last in a case: zero-chunk recall does no I/O; fallback,
//! indexed and as-of recall return the model's gated sets, truncated, in the
//! writer's order; with retrieval provenance on, one event records exactly the
//! returned chunks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, ConceptId, ContextBudget, Embedder, EpistemicError, EpistemicReader, FilterMeta,
    GraphReader, GraphStore, GraphValue, GraphWrite, ProvenanceSource, RecallQuery, RunContext,
    SemanticIndex,
};
use mem_gecko::MemWriter;
use serde_json::Value;

use crate::coverage::{Coverage, Trigger};
use crate::harness::{Db, IdMap};
use crate::model::{FRESH, Model, T};
use crate::reads::{R, ReadError, actors, bix_str};

/// The similarity the stub index gives the i-th model belief; repeats make ties.
const SIMS: [f32; 4] = [0.9, 0.5, 0.5, 0.1];

/// A store that counts the reads and writes passed to `inner`.
pub struct CountingStore {
    inner: Arc<dyn GraphStore>,
    reads: AtomicUsize,
    writes: AtomicUsize,
}

impl CountingStore {
    fn new(inner: Arc<dyn GraphStore>) -> Arc<Self> {
        Arc::new(CountingStore {
            inner,
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
        })
    }

    fn io(&self) -> (usize, usize) {
        (
            self.reads.load(Ordering::SeqCst),
            self.writes.load(Ordering::SeqCst),
        )
    }
}

#[async_trait]
impl GraphReader for CountingStore {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(query, vars, row).await
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read_rows(query, vars, rows).await
    }
}

#[async_trait]
impl GraphStore for CountingStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<T>, EpistemicError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write(ops).await
    }
}

/// An embedder with one fixed vector (copied from
/// `tests/writer_reader_integration/support.rs`).
struct StubEmbedder;

impl Embedder for StubEmbedder {
    fn model_id(&self) -> &str {
        "stub"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
}

/// An index returning a fixed candidate list, gateable ids included (copied from
/// `tests/writer_reader_integration/support.rs`).
struct StubIndex {
    candidates: Vec<(ConceptId, f32)>,
}

impl SemanticIndex for StubIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn query(
        &self,
        _v: &[f32],
        _k: usize,
        _p: &FilterMeta,
    ) -> Result<Vec<(ConceptId, f32)>, EpistemicError> {
        Ok(self.candidates.clone())
    }
    fn model_id(&self) -> &str {
        "stub"
    }
}

fn mismatch(m: String) -> ReadError {
    ReadError::Mismatch(m)
}

fn query(as_of: Option<T>, known_at: Option<T>) -> RecallQuery {
    RecallQuery {
        text: "oracle".into(),
        as_of,
        known_at,
    }
}

/// Every retrieval event in the database, each with the ids it surfaced (none
/// included).
async fn events(db: &Db) -> Result<BTreeMap<String, BTreeSet<String>>, EpistemicError> {
    let store = db.store();
    let mut out: BTreeMap<String, BTreeSet<String>> = store
        .read(
            "match $re isa retrieval-event, has concept-id $id; fetch { \"re\": $id };",
            &[],
            &[],
        )
        .await?
        .iter()
        .filter_map(|d| d["re"].as_str().map(|re| (re.to_string(), BTreeSet::new())))
        .collect();
    for d in store
        .read(
            "match $re isa retrieval-event, has concept-id $id;
               surfaced (surfacer: $re, item: $i); $i has concept-id $iid;
             fetch { \"re\": $id, \"i\": $iid };",
            &[],
            &[],
        )
        .await?
    {
        if let (Some(re), Some(i)) = (d["re"].as_str(), d["i"].as_str()) {
            out.entry(re.into()).or_default().insert(i.into());
        }
    }
    Ok(out)
}

/// The events in `after` that are not in `before`.
fn new_events(
    before: &BTreeMap<String, BTreeSet<String>>,
    after: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<BTreeSet<String>> {
    after
        .iter()
        .filter(|(re, _)| !before.contains_key(*re))
        .map(|(_, s)| s.clone())
        .collect()
}

/// The model indices of `chunks`, failing on an unknown id or a repeated one.
pub fn chunk_ids(ids: &IdMap, chunks: &[gecko_extension_api::Chunk], what: &str) -> R<Vec<usize>> {
    let got: Vec<usize> = chunks
        .iter()
        .map(|c| bix_str(ids, &c.id.0))
        .collect::<R<_>>()?;
    let set: BTreeSet<usize> = got.iter().copied().collect();
    if set.len() != got.len() {
        return Err(mismatch(format!("{what} returned a belief twice: {got:?}")));
    }
    Ok(got)
}

/// `x` ranks strictly above `y` on the inputs rank is monotone in: salience and
/// `last-access` both at least `y`'s, one strictly.
fn dominates(model: &Model, x: usize, y: usize) -> bool {
    let (a, b) = (&model.beliefs[x], &model.beliefs[y]);
    a.salience >= b.salience
        && a.last_access >= b.last_access
        && (a.salience > b.salience || a.last_access > b.last_access)
}

fn same_rank_inputs(model: &Model, x: usize, y: usize) -> bool {
    let (a, b) = (&model.beliefs[x], &model.beliefs[y]);
    a.salience == b.salience && a.last_access == b.last_access
}

/// `first` may come before `second` in the writer's order (rank, then similarity,
/// then id ascending).
fn may_precede(model: &Model, ids: &IdMap, first: usize, second: usize) -> bool {
    if dominates(model, second, first) {
        return false;
    }
    if !same_rank_inputs(model, first, second) {
        return true;
    }
    let (sf, ss) = (SIMS[first % SIMS.len()], SIMS[second % SIMS.len()]);
    sf > ss || (sf == ss && ids.beliefs[first].0 < ids.beliefs[second].0)
}

/// A recalling writer over a counting store, with the stub index when `index`.
fn recall_writer(
    db: &Db,
    index: bool,
    candidates: &[(ConceptId, f32)],
    now: T,
    provenance: bool,
) -> (MemWriter, Arc<CountingStore>) {
    let store = CountingStore::new(Arc::new(db.store()));
    let emb: Option<Arc<dyn Embedder>> = index.then(|| Arc::new(StubEmbedder) as _);
    let idx: Option<Arc<dyn SemanticIndex>> = index.then(|| {
        Arc::new(StubIndex {
            candidates: candidates.to_vec(),
        }) as _
    });
    let w = MemWriter::new(store.clone(), emb, idx)
        .with_clock(Arc::new(gecko_engine::db::write_stamp::FixedClock(now)))
        .with_retrieval_provenance(provenance);
    (w, store)
}

/// Every recall check for every actor; `now` is after every committed stamp, and
/// `sample` holds (world time, system time) pairs before it for as-of recall.
pub async fn recall_checks(
    db: &Db,
    model: &Model,
    ids: &IdMap,
    now: T,
    sample: &[(T, T)],
    cov: &Coverage,
) -> R<()> {
    let nb = model.beliefs.len();
    let candidates: Vec<(ConceptId, f32)> = (0..nb)
        .map(|b| (ConceptId(ids.beliefs[b].0.clone()), SIMS[b % SIMS.len()]))
        .collect();
    for actor in actors() {
        let provenance = actor != FRESH;
        let ctx = RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, now);
        let writer = |index: bool| recall_writer(db, index, &candidates, now, provenance);

        // Zero chunks: nothing returned, no I/O, on every path.
        for (index, q) in [
            (true, query(None, None)),
            (false, query(None, None)),
            (true, query(Some(now), None)),
        ] {
            let (w, store) = writer(index);
            let got = w.recall(&ctx, q, ContextBudget { max_chunks: 0 }).await?;
            if !got.is_empty() || store.io() != (0, 0) {
                return Err(mismatch(format!(
                    "zero-chunk recall({actor}, index {index}): {} chunks, (reads, writes) {:?}",
                    got.len(),
                    store.io()
                )));
            }
        }
        cov.hit(Trigger::ZeroChunkRecall);

        let gated = model.select_for_context(actor, now);
        if gated.len() < nb {
            cov.hit(Trigger::IndexedRecallGatedOut);
        }
        for max in [nb + 1, (gated.len() / 2).max(1)] {
            let budget = ContextBudget { max_chunks: max };
            let before = events(db).await?;

            // Fallback recall records no retrieval event.
            let (w, _) = writer(false);
            let chunks = w.recall(&ctx, query(None, None), budget).await?;
            let what = format!("fallback recall({actor}, {max})");
            let got = chunk_ids(ids, &chunks, &what)?;
            let set: BTreeSet<usize> = got.iter().copied().collect();
            if !set.is_subset(&gated) || got.len() != max.min(gated.len()) {
                return Err(mismatch(format!("{what}: {got:?}, gated {gated:?}")));
            }
            let mid = events(db).await?;
            if !new_events(&before, &mid).is_empty() {
                return Err(mismatch(format!("{what} recorded a retrieval event")));
            }

            // Indexed recall.
            let (w, _) = writer(true);
            let chunks = w.recall(&ctx, query(None, None), budget).await?;
            let what = format!("indexed recall({actor}, {max})");
            let got = chunk_ids(ids, &chunks, &what)?;
            let set: BTreeSet<usize> = got.iter().copied().collect();
            if !set.is_subset(&gated) || got.len() != max.min(gated.len()) {
                return Err(mismatch(format!("{what}: {got:?}, gated {gated:?}")));
            }
            if provenance && gated.len() > max {
                cov.hit(Trigger::IndexedRecallTruncatedWithProvenance);
            }
            if got.iter().enumerate().any(|(i, &a)| {
                got[i + 1..].iter().any(|&b| {
                    same_rank_inputs(model, a, b) && SIMS[a % SIMS.len()] == SIMS[b % SIMS.len()]
                })
            }) {
                cov.hit(Trigger::IndexedRecallRankTie);
            }
            for w2 in got.windows(2) {
                if !may_precede(model, ids, w2[0], w2[1]) {
                    return Err(mismatch(format!(
                        "{what}: {} before {} breaks the order: {got:?}",
                        w2[0], w2[1]
                    )));
                }
            }
            if let Some(&last) = got.last() {
                for &c in gated.difference(&set) {
                    if !may_precede(model, ids, last, c) {
                        return Err(mismatch(format!(
                            "{what}: omitted {c} ranks above returned {last}"
                        )));
                    }
                }
            }
            let after = events(db).await?;
            let new = new_events(&mid, &after);
            let returned: BTreeSet<String> = chunks.iter().map(|c| c.id.0.clone()).collect();
            let want = if provenance && !returned.is_empty() {
                vec![returned.clone()]
            } else {
                Vec::new()
            };
            if new != want {
                return Err(mismatch(format!(
                    "{what}: events {new:?}, returned {returned:?}"
                )));
            }
        }

        // As-of and known-at recall at earlier points, at a budget above every set;
        // none records a retrieval event.
        let budget = ContextBudget { max_chunks: nb + 1 };
        let (w, _) = writer(false);
        let before = events(db).await?;
        for &(vt, s) in sample {
            for (q, want) in [
                (query(Some(vt), None), model.believed_at(Some(actor), vt)),
                (
                    query(Some(vt), Some(s)),
                    model.believed_as_of(Some(actor), vt, s),
                ),
                (
                    query(None, Some(s)),
                    model.believed_as_of(Some(actor), s, s),
                ),
            ] {
                let what = format!("as-of recall({actor}, {:?}, {:?})", q.as_of, q.known_at);
                let chunks = w.recall(&ctx, q, budget).await?;
                let got: BTreeSet<usize> = chunk_ids(ids, &chunks, &what)?.into_iter().collect();
                if got != want {
                    return Err(mismatch(format!(
                        "{what}: {got:?}, the model expected {want:?}"
                    )));
                }
            }
        }
        if !new_events(&before, &events(db).await?).is_empty() {
            return Err(mismatch(format!(
                "as-of recall({actor}) recorded a retrieval event"
            )));
        }
    }
    Ok(())
}
