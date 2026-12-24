//! Recall checks, run last in a case: zero-chunk recall does no I/O; fallback,
//! vector and as-of recall return the model's gated sets, truncated, in the
//! writer's order; with retrieval provenance on, one event records exactly the
//! returned chunks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, ContextBudget, Embedder, EpistemicError, EpistemicReader, GraphReader, GraphStore,
    GraphValue, GraphWrite, ProvenanceSource, RecallQuery, RunContext,
};
use mem_gecko::MemWriter;
use serde_json::Value;

use crate::coverage::{Coverage, Trigger};
use crate::harness::{Db, IdMap};
use crate::model::{FRESH, Model, T};
use crate::reads::{R, ReadError, actors, bix_str};

/// The cosine similarity between the recall query and the i-th model belief's
/// embedding; repeats make ties, and 0.92 and 0.91 are a close pair. None sits near a
/// ladder rung (a multiple of 0.05), so `f32` rounding never moves a belief across one.
const SIMS: [f64; 8] = [0.92, 0.52, 0.52, 0.12, 0.91, 0.52, 0.52, 0.12];

/// The width of a stored `belief-embedding`.
const DIM: usize = 1024;

/// The ladder's rungs over [`STUB_FLOOR`](mem_gecko::STUB_FLOOR), descending: 0.80
/// down in steps of 0.05 while above the floor, then the floor.
fn rungs() -> Vec<f64> {
    let floor = mem_gecko::STUB_FLOOR;
    let mut out: Vec<f64> = (0..)
        .map(|i| f64::from(80 - 5 * i) / 100.0)
        .take_while(|t| *t > floor + 1e-9)
        .collect();
    out.push(floor);
    out
}

/// The similarity of model belief `b` to the recall query.
fn sim(b: usize) -> f64 {
    SIMS[b % SIMS.len()]
}

/// The text the harness gives model belief `b`.
pub fn belief_text(b: usize) -> String {
    format!("oracle belief {b}")
}

/// An embedder whose vectors have designed cosines: every query embeds to the first
/// axis, and the document `oracle belief <b>` to a unit vector at cosine [`sim`]`(b)`
/// from it, its remainder on an axis of its own.
pub struct DesignedEmbedder;

impl Embedder for DesignedEmbedder {
    fn model_id(&self) -> &str {
        "oracle-designed@1024"
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        let mut v = vec![0.0; DIM];
        v[0] = 1.0;
        Ok(v)
    }
    fn embed_document(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        let b: usize = t
            .strip_prefix("oracle belief ")
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| EpistemicError::Embedding(format!("not an oracle belief: {t}")))?;
        let s = sim(b);
        let mut v = vec![0.0; DIM];
        v[0] = s as f32;
        v[1 + b % (DIM - 1)] = (1.0 - s * s).sqrt() as f32;
        Ok(v)
    }
}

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

    async fn read_until(
        &self,
        queries: &[String],
        vars: &[String],
        row: &[GraphValue],
        min_distinct: usize,
        key: &str,
    ) -> Result<Vec<Value>, EpistemicError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner
            .read_until(queries, vars, row, min_distinct, key)
            .await
    }
}

#[async_trait]
impl GraphStore for CountingStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<T>, EpistemicError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write(ops).await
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

fn same_rank_inputs(model: &Model, x: usize, y: usize) -> bool {
    let (a, b) = (&model.beliefs[x], &model.beliefs[y]);
    a.salience == b.salience && a.last_access == b.last_access
}

/// `first` may come before `second`. More than 0.05 apart in similarity, the closer goes
/// first. Otherwise `second` must not be at least `first`'s equal on similarity, salience
/// and last access and better on one; equal on all three, the smaller id goes first.
fn may_precede(model: &Model, ids: &IdMap, first: usize, second: usize) -> bool {
    let (sf, ss) = (sim(first), sim(second));
    if (sf - ss).abs() > 0.05 {
        return sf > ss;
    }
    if sf == ss && same_rank_inputs(model, first, second) {
        return ids.beliefs[first].0 < ids.beliefs[second].0;
    }
    let (a, b) = (&model.beliefs[first], &model.beliefs[second]);
    !(ss >= sf && b.salience >= a.salience && b.last_access >= a.last_access)
}

/// The pool the ladder answers `k` from: the gated beliefs at or above the first rung
/// that holds at least `k` of them, or every gated belief when none does.
fn ladder_pool(gated: &BTreeSet<usize>, k: usize) -> BTreeSet<usize> {
    let at = |rung: f64| -> BTreeSet<usize> {
        gated.iter().copied().filter(|&b| sim(b) >= rung).collect()
    };
    rungs()
        .into_iter()
        .map(at)
        .find(|pool| pool.len() >= k)
        .unwrap_or_else(|| gated.clone())
}

/// A recalling writer over a counting store, with the designed embedder when
/// `vector`.
fn recall_writer(
    db: &Db,
    vector: bool,
    now: T,
    provenance: bool,
) -> (MemWriter, Arc<CountingStore>) {
    let store = CountingStore::new(Arc::new(db.store()));
    let emb: Option<Arc<dyn Embedder>> = vector.then(|| Arc::new(DesignedEmbedder) as _);
    let w = MemWriter::new(store.clone(), emb)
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
    for actor in actors() {
        let provenance = actor != FRESH;
        let ctx = RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, now);
        let writer = |vector: bool| recall_writer(db, vector, now, provenance);

        // Zero chunks: nothing returned, no I/O, on every path.
        for (vector, q) in [
            (true, query(None, None)),
            (false, query(None, None)),
            (true, query(Some(now), None)),
        ] {
            let (w, store) = writer(vector);
            let got = w.recall(&ctx, q, ContextBudget { max_chunks: 0 }).await?;
            if !got.is_empty() || store.io() != (0, 0) {
                return Err(mismatch(format!(
                    "zero-chunk recall({actor}, vector {vector}): {} chunks, (reads, writes) {:?}",
                    got.len(),
                    store.io()
                )));
            }
        }
        cov.hit(Trigger::ZeroChunkRecall);

        let gated = model.select_for_context(actor, now);
        if gated.len() < nb {
            cov.hit(Trigger::VectorRecallGatedOut);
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

            // Vector recall answers from the winning rung's pool.
            let (w, _) = writer(true);
            let chunks = w.recall(&ctx, query(None, None), budget).await?;
            let what = format!("vector recall({actor}, {max})");
            let got = chunk_ids(ids, &chunks, &what)?;
            let set: BTreeSet<usize> = got.iter().copied().collect();
            let pool = ladder_pool(&gated, max);
            if !set.is_subset(&pool) || got.len() != max.min(pool.len()) {
                return Err(mismatch(format!(
                    "{what}: {got:?}, pool {pool:?}, gated {gated:?}"
                )));
            }
            if provenance && gated.len() > max {
                cov.hit(Trigger::VectorRecallTruncatedWithProvenance);
            }
            if got.iter().enumerate().any(|(i, &a)| {
                got[i + 1..]
                    .iter()
                    .any(|&b| same_rank_inputs(model, a, b) && sim(a) == sim(b))
            }) {
                cov.hit(Trigger::VectorRecallRankTie);
            }
            // `may_precede` is not transitive, so every pair is checked, not only neighbours.
            for (i, &a) in got.iter().enumerate() {
                for &b in &got[i + 1..] {
                    if !may_precede(model, ids, a, b) {
                        return Err(mismatch(format!(
                            "{what}: {a} before {b} breaks the order: {got:?}"
                        )));
                    }
                }
                for &c in pool.difference(&set) {
                    if !may_precede(model, ids, a, c) {
                        return Err(mismatch(format!(
                            "{what}: omitted {c} ranks above returned {a}"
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
