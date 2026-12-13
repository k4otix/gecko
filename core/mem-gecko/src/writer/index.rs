//! The semantic-index side of the writer: startup reconciliation with the graph and
//! the best-effort post-commit index hooks (invariant 8).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gecko_extension_api::{
    ActorId, BeliefDraft, BeliefState, ConceptId, DateTime, Embedder, EpistemicError, FilterMeta,
    MemId, SemanticIndex, Visibility,
};
use serde_json::Value;
use tracing::warn;

use super::{MemWriter, Result, count_field, dt_field, max_field, str_field};
use crate::tql;

/// What a startup reconciliation changed in the index.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexReconciliation {
    /// Ids the index holds afterwards that it did not hold before.
    pub added: usize,
    /// Ids the index held before that it no longer holds.
    pub removed: usize,
    /// Held ids whose owner or visibility disagreed with the graph and were embedded
    /// again with the graph's.
    pub repaired: usize,
    /// Embeds and index updates that failed. The index is in step with the graph
    /// only when this is zero.
    pub failures: usize,
}

impl IndexReconciliation {
    /// Whether the reconciliation changed nothing and met no failure.
    pub fn is_noop(&self) -> bool {
        self.added == 0 && self.removed == 0 && self.repaired == 0 && self.failures == 0
    }
}

/// Whether a semantic index may be out of step with its graph. A writer raises
/// it when an index update it attempted failed, in a reconciliation or in a
/// post-commit hook; whoever reconciles the index lowers it. A host that keeps
/// one index open across runs shares one flag between their writers
/// ([`MemWriter::with_index_drift`]) to learn when to reconcile again.
#[derive(Debug, Default)]
pub struct IndexDrift(AtomicBool);

impl IndexDrift {
    /// A raised flag: the state of an index nothing has reconciled yet.
    pub fn raised() -> Self {
        Self(AtomicBool::new(true))
    }

    /// Marks the index as possibly out of step.
    pub fn raise(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Lowers the flag and returns whether it was raised.
    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }

    /// Whether the flag is raised.
    pub fn is_raised(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A fingerprint of a database's `belief-validity` rows, which its semantic index
/// is built from. It changes whenever the indexed set may have changed: the counts
/// only grow, and the latest stamps tell a recreated database apart from the one it
/// replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexWatermark {
    /// `belief-validity` rows.
    pub validity_rows: u64,
    /// `belief-validity` rows whose `recorded-to` is set.
    pub closed_validity_rows: u64,
    /// The latest `recorded-from` of any `belief-validity` row.
    pub last_recorded_from: Option<DateTime>,
    /// The latest `recorded-to` of any `belief-validity` row.
    pub last_recorded_to: Option<DateTime>,
}

/// Whether a run's writer changed its semantic index after a commit: set by every
/// post-commit index update the writer starts, whatever its outcome, and never by a
/// reconciliation. A host reads it to learn whether a run's index changes needed
/// saving.
#[derive(Debug, Default)]
pub struct IndexChanged(AtomicBool);

impl IndexChanged {
    /// Records that an index update was started.
    pub fn mark(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether an index update was started.
    pub fn is_marked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One embeddable graph item: its id, text and pre-filter.
type Embeddable = (ConceptId, String, FilterMeta);
/// One embedded item, ready for `upsert_many`.
type Embedded = (ConceptId, Vec<f32>, FilterMeta);

impl MemWriter {
    /// The instant a stamped batch was committed at: the stamp the store used. A
    /// store that returns no stamp for it stamps nothing, so this warns and falls
    /// back to the writer's clock, which only the best-effort index hooks read.
    pub(super) fn committed_at(&self, stamp: Option<DateTime>) -> DateTime {
        stamp.unwrap_or_else(|| {
            tracing::warn!(
                "the graph store returned no write stamp for a stamped batch; \
                 the index hooks use the writer's clock"
            );
            self.clock.now()
        })
    }

    /// Reads the database's [`IndexWatermark`] in one read transaction.
    pub async fn index_watermark(&self) -> Result<IndexWatermark> {
        let docs = self
            .graph
            .read(tql::index_watermark_read(), &[], &[])
            .await?;
        let [d] = docs.as_slice() else {
            return Err(EpistemicError::Storage(format!(
                "the index watermark read returned {} documents, not one",
                docs.len()
            )));
        };
        Ok(IndexWatermark {
            validity_rows: count_field(d, "rows")?,
            closed_validity_rows: count_field(d, "closed")?,
            last_recorded_from: max_field(d, "last_from")?,
            last_recorded_to: max_field(d, "last_to")?,
        })
    }

    /// Enumerates the beliefs the index holds — those with a currently believed
    /// interval that has not ended now — as `(id, text, FilterMeta)`, sorted and
    /// de-duplicated by concept-id, a belief with several such intervals keeping the
    /// earliest start (and, among owners, the least). Only beliefs are recallable, so
    /// only beliefs are indexed. The graph is the source of truth; the index is
    /// reconstructible from this (invariant 8).
    pub async fn enumerate_current_beliefs(&self) -> Result<Vec<Embeddable>> {
        let now = self.clock.now();
        let (q, v, r) = tql::enumerate_beliefs_read(now);
        let mut out: Vec<Embeddable> = self
            .graph
            .read(&q, &v, &r)
            .await?
            .iter()
            .filter_map(|d| row_to_embeddable(d, now))
            .collect();
        out.sort_by(|a, b| {
            a.0.0
                .cmp(&b.0.0)
                .then(a.2.valid_from.cmp(&b.2.valid_from))
                .then(a.2.owner.0.cmp(&b.2.owner.0))
        });
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }

    /// Brings the index in step with the graph's current state; call once at startup
    /// before serving recalls. A model change (or an empty self-managed index)
    /// rebuilds from scratch; otherwise stale ids are removed, and missing ones, and
    /// held ones whose owner or visibility differs from the graph's, are embedded, so
    /// matching ids and pre-filters embed nothing. The report counts what the index
    /// holds afterwards, in memory, whether or not saving it succeeded. Index
    /// failures only warn, are counted in the report and raise the writer's
    /// [`IndexDrift`]: the graph read is the one error this returns. A no-op
    /// without embedder and index.
    pub async fn reconcile_index(&self) -> Result<IndexReconciliation> {
        let (Some(emb), Some(idx)) = (&self.embedder, &self.index) else {
            return Ok(IndexReconciliation::default());
        };
        let report = self.reconcile(emb, idx).await?;
        if report.failures > 0 {
            self.index_drift.raise();
        }
        Ok(report)
    }

    async fn reconcile(
        &self,
        emb: &Arc<dyn Embedder>,
        idx: &Arc<dyn gecko_extension_api::SemanticIndex>,
    ) -> Result<IndexReconciliation> {
        // The held ids are read before the graph, so an id another run commits and
        // indexes meanwhile is at worst embedded again, never removed as stale. Every
        // read of the index waits on its lock, which a persist holds, so each runs on
        // the blocking pool.
        let model_matches = idx.model_id() == emb.model_id();
        let mut report = IndexReconciliation::default();
        let Some((held, empty, len)) = read_index("held-id read", idx, move |index| {
            let held = if model_matches { index.held() } else { None };
            // Emptiness and length matter only on the rebuild path.
            let (empty, len) = match held {
                Some(_) => (false, 0),
                None => {
                    let len = index.len();
                    (len == 0, len)
                }
            };
            (held, empty, len)
        })
        .await
        else {
            report.failures = 1;
            return Ok(report);
        };
        let graph = self.enumerate_current_beliefs().await?;
        match held {
            Some(held) => {
                let current: HashSet<&ConceptId> = graph.iter().map(|(id, _, _)| id).collect();
                let stale: Vec<ConceptId> = held
                    .keys()
                    .filter(|id| !current.contains(id))
                    .cloned()
                    .collect();
                // A held id whose pre-filter disagrees with the graph is embedded again
                // and replaced: the index keeps no way to rewrite a pre-filter alone.
                let missing: Vec<Embeddable> = graph
                    .into_iter()
                    .filter(|(id, _, meta)| held.get(id).is_none_or(|h| !same_scope(h, meta)))
                    .collect();
                if stale.is_empty() && missing.is_empty() {
                    return Ok(report);
                }
                let mismatched: Vec<(ConceptId, FilterMeta)> = missing
                    .iter()
                    .filter(|(id, _, _)| held.contains_key(id))
                    .map(|(id, _, meta)| (id.clone(), meta.clone()))
                    .collect();
                // Remove first, so a later embed or upsert failure never leaves
                // another graph's vectors behind.
                if !stale.is_empty() {
                    let index = idx.clone();
                    report.failures +=
                        on_blocking_pool("stale-vector removal", move || index.remove_many(stale))
                            .await;
                }
                report.failures += self.add_embedded(emb, idx, missing).await;
                match read_index("held read", idx, |index| index.held().unwrap_or_default()).await {
                    Some(after) => {
                        report.repaired = mismatched
                            .iter()
                            .filter(|(id, meta)| after.get(id).is_some_and(|h| same_scope(h, meta)))
                            .count();
                        report.removed = held.keys().filter(|id| !after.contains_key(*id)).count();
                        report.added = after.keys().filter(|id| !held.contains_key(*id)).count();
                    }
                    None => report.failures += 1,
                }
            }
            None if !model_matches || empty => {
                report.removed = len;
                let index = idx.clone();
                report.failures += on_blocking_pool("index reset", move || {
                    index.reset();
                    Ok(())
                })
                .await;
                report.failures += self.add_embedded(emb, idx, graph).await;
                match read_index("length read", idx, |index| index.len()).await {
                    Some(len) => report.added = len,
                    None => report.failures += 1,
                }
            }
            None => {}
        }
        Ok(report)
    }

    /// Embeds `items` and adds them in one batch, both on the blocking pool.
    /// Failures only warn; returns how many there were.
    async fn add_embedded(
        &self,
        emb: &Arc<dyn Embedder>,
        idx: &Arc<dyn gecko_extension_api::SemanticIndex>,
        items: Vec<Embeddable>,
    ) -> usize {
        let (embedded, mut failures) = embed_batch(emb.clone(), items).await;
        if !embedded.is_empty() {
            let index = idx.clone();
            failures += on_blocking_pool("batch upsert", move || index.upsert_many(embedded)).await;
        }
        failures
    }

    // ── Best-effort index hooks (post-commit; never fail the graph write) ────

    /// Embeds and upserts one committed item on the blocking pool. A failure, or a
    /// panic, warns, raises the writer's [`IndexDrift`] and never fails the caller;
    /// the next reconciliation indexes it. A caller dropped while the update runs
    /// still gets the update, and the drift is raised.
    pub(super) async fn best_effort_index(&self, id: &MemId, text: &str, meta: FilterMeta) {
        let (Some(emb), Some(idx)) = (&self.embedder, &self.index) else {
            return; // index disabled: skip embed/upsert entirely.
        };
        let (emb, idx) = (Arc::clone(emb), Arc::clone(idx));
        let (key, text) = (id.0.clone(), text.to_string());
        self.spawn_hook(id.0.clone(), move |drift| {
            upsert_one(&*emb, &*idx, drift, key, &text, meta);
        })
        .await;
    }

    /// Removes one vector on the blocking pool via [`SemanticIndex::remove`]. Gated
    /// on BOTH embedder+index present — a vector is upserted only when both are (see
    /// [`best_effort_index`](Self::best_effort_index)), so a remove is attempted
    /// exactly when an upsert would have happened. A failure, or a panic, warns,
    /// raises the writer's [`IndexDrift`] and **never** fails the caller; the next
    /// reconciliation removes the id (invariant 8: the graph is the source of truth;
    /// the index is rebuildable).
    pub(super) async fn best_effort_remove(&self, id: ConceptId) {
        let (true, Some(idx)) = (self.embedder.is_some(), &self.index) else {
            return;
        };
        let idx = Arc::clone(idx);
        self.spawn_hook(id.0.clone(), move |drift| {
            remove_one(&*idx, drift, id);
        })
        .await;
    }

    /// Removes `old`'s vector and indexes `new` in one blocking task, so a caller
    /// dropped between the two can never leave `new` unindexed without drift. A
    /// failed remove warns and raises drift, and `new` is still indexed.
    pub(super) async fn best_effort_replace(
        &self,
        old: ConceptId,
        new: &MemId,
        text: &str,
        meta: FilterMeta,
    ) {
        let (Some(emb), Some(idx)) = (&self.embedder, &self.index) else {
            return;
        };
        let (emb, idx) = (Arc::clone(emb), Arc::clone(idx));
        let (key, text) = (new.0.clone(), text.to_string());
        self.spawn_hook(new.0.clone(), move |drift| {
            remove_one(&*idx, drift, old);
            upsert_one(&*emb, &*idx, drift, key, &text, meta);
        })
        .await;
    }

    /// Runs one index hook on the blocking pool. The task is spawned before the first
    /// await, so it starts in the poll that reached the hook and runs to completion
    /// even if the caller is dropped; `work` reports its own failures to the drift
    /// flag, and a guard raises it if the task panics or never runs.
    ///
    /// A caller dropped before the task finishes raises the flag at once, and the
    /// task raises it again once its write has landed: a reconciliation that took
    /// the first flag may have run before that late write, and a later write to the
    /// same id may have landed before it, so the next reconciliation must check.
    async fn spawn_hook(&self, id: String, work: impl FnOnce(&IndexDrift) + Send + 'static) {
        self.index_changed.mark();
        let drift = Arc::clone(&self.index_drift);
        let abandoned = Arc::new(AtomicBool::new(false));
        let task_guard = RaiseOnDrop::new(Arc::clone(&drift));
        let caller_guard = AbandonGuard {
            abandoned: Some(Arc::clone(&abandoned)),
            drift: Arc::clone(&drift),
        };
        let task = tokio::task::spawn_blocking(move || {
            work(&drift);
            if abandoned.load(Ordering::Acquire) {
                drift.raise();
            }
            task_guard.disarm();
        });
        let joined = task.await;
        caller_guard.disarm();
        if let Err(e) = joined {
            warn!(id = %id, error = %e, "semantic index: index update task failed");
        }
    }

    /// The pre-filter of a belief drafted as `b`, newly asserted by `owner`, whose
    /// interval starts at `valid_from`. The writing actor owns the belief, so it owns
    /// the pre-filter too.
    pub(super) fn belief_meta(
        owner: &ActorId,
        visibility: Visibility,
        valid_from: DateTime,
    ) -> FilterMeta {
        FilterMeta {
            owner: owner.clone(),
            visibility,
            belief_state: BeliefState::Asserted,
            valid_from,
        }
    }

    /// Indexes belief `id`, newly committed by `owner` and drafted as `b`, with its
    /// interval `[valid_from, b.valid_to)`, unless that interval had already ended at
    /// `now`.
    pub(super) async fn index_new_belief(
        &self,
        owner: &ActorId,
        id: &MemId,
        b: &BeliefDraft,
        visibility: Visibility,
        valid_from: DateTime,
        now: DateTime,
    ) {
        if not_ended(b.valid_to, now) {
            let meta = Self::belief_meta(owner, visibility, valid_from);
            self.best_effort_index(id, &b.text, meta).await;
        }
    }
}

/// Whether two pre-filters scope a vector alike: the same owner and visibility, the
/// fields the index's pre-filter reads.
fn same_scope(a: &FilterMeta, b: &FilterMeta) -> bool {
    a.owner == b.owner && a.visibility == b.visibility
}

/// Whether an interval ending at `valid_to` (open when `None`) has not ended at `now`.
pub(super) fn not_ended(valid_to: Option<DateTime>, now: DateTime) -> bool {
    valid_to.is_none_or(|vt| vt > now)
}

/// Raises its drift flag when dropped, unless disarmed: an index hook that panics,
/// whose task never runs, or whose caller is dropped before the hook is spawned,
/// still flags the index.
pub(super) struct RaiseOnDrop(Option<Arc<IndexDrift>>);

impl RaiseOnDrop {
    pub(super) fn new(drift: Arc<IndexDrift>) -> Self {
        Self(Some(drift))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for RaiseOnDrop {
    fn drop(&mut self) {
        if let Some(drift) = &self.0 {
            drift.raise();
        }
    }
}

/// Marks an index hook's caller as gone, and raises its drift flag, when dropped
/// before the hook's task finished.
struct AbandonGuard {
    abandoned: Option<Arc<AtomicBool>>,
    drift: Arc<IndexDrift>,
}

impl AbandonGuard {
    fn disarm(mut self) {
        self.abandoned = None;
    }
}

impl Drop for AbandonGuard {
    fn drop(&mut self) {
        if let Some(abandoned) = &self.abandoned {
            abandoned.store(true, Ordering::Release);
            self.drift.raise();
        }
    }
}

/// Embeds `text` and upserts it as `id`; a failure warns and raises `drift`.
fn upsert_one(
    emb: &dyn Embedder,
    idx: &dyn SemanticIndex,
    drift: &IndexDrift,
    id: String,
    text: &str,
    meta: FilterMeta,
) {
    let result = emb
        .embed_document(text)
        .and_then(|v| idx.upsert(ConceptId(id.clone()), &v, meta));
    if let Err(e) = result {
        warn!(id = %id, error = %e, "semantic index: upsert failed");
        drift.raise();
    }
}

/// Removes `id`'s vector; a failure warns and raises `drift`.
fn remove_one(idx: &dyn SemanticIndex, drift: &IndexDrift, id: ConceptId) {
    if let Err(e) = idx.remove(id.clone()) {
        warn!(id = %id.0, error = %e, "semantic index: remove failed");
        drift.raise();
    }
}

/// Parses an enumerate row into `(ConceptId, text, FilterMeta)`. The
/// `belief-state` is treated as asserted (the enumerate query returns only what the
/// index holds), `visibility` falls back to private when absent, and `valid_from`
/// to `now`. Returns `None` when the mandatory id is missing.
fn row_to_embeddable(d: &Value, now: DateTime) -> Option<Embeddable> {
    let id = str_field(d, "id");
    if id.is_empty() {
        return None;
    }
    let text = str_field(d, "text");
    let visibility = d
        .get("vis")
        .and_then(|v| v.as_str())
        .and_then(Visibility::from_str)
        .unwrap_or(Visibility::Private);
    let meta = FilterMeta {
        owner: ActorId::new(str_field(d, "owner")),
        visibility,
        belief_state: BeliefState::Asserted,
        valid_from: dt_field(d, "vf").unwrap_or(now),
    };
    Some((ConceptId(id), text, meta))
}

/// Embeds `items` on the blocking pool (embedding is CPU-heavy). An item whose embed
/// fails is skipped with a warning; the next reconciliation retries it. Returns the
/// embedded items and how many were skipped.
async fn embed_batch(emb: Arc<dyn Embedder>, items: Vec<Embeddable>) -> (Vec<Embedded>, usize) {
    if items.is_empty() {
        return (Vec::new(), 0);
    }
    let wanted = items.len();
    let joined = tokio::task::spawn_blocking(move || {
        items
            .into_iter()
            .filter_map(|(id, text, meta)| match emb.embed_document(&text) {
                Ok(v) => Some((id, v, meta)),
                Err(e) => {
                    warn!(id = %id.0, error = %e, "semantic index: embed failed");
                    None
                }
            })
            .collect::<Vec<Embedded>>()
    })
    .await;
    let embedded = joined.unwrap_or_else(|e| {
        warn!(error = %e, "semantic index: embedding task failed");
        Vec::new()
    });
    let skipped = wanted - embedded.len();
    (embedded, skipped)
}

/// Runs one read of the index on the blocking pool. A panic in it warns and is
/// `None`.
async fn read_index<T: Send + 'static>(
    what: &'static str,
    idx: &Arc<dyn SemanticIndex>,
    read: impl FnOnce(&dyn SemanticIndex) -> T + Send + 'static,
) -> Option<T> {
    let index = Arc::clone(idx);
    match tokio::task::spawn_blocking(move || read(&*index)).await {
        Ok(value) => Some(value),
        Err(e) => {
            warn!(error = %e, "semantic index: {what} task failed");
            None
        }
    }
}

/// Runs one index operation on the blocking pool (it may rebuild the ANN graph and
/// write the snapshot file). A failure, or a panic in the task, warns. Returns the
/// number of failures: 0 or 1.
async fn on_blocking_pool(
    what: &'static str,
    op: impl FnOnce() -> Result<()> + Send + 'static,
) -> usize {
    match tokio::task::spawn_blocking(op).await {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            warn!(error = %e, "semantic index: {what} failed");
            1
        }
        Err(e) => {
            warn!(error = %e, "semantic index: {what} task failed");
            1
        }
    }
}

#[cfg(test)]
mod reconciliation_tests {
    use super::IndexReconciliation;

    #[test]
    fn only_an_empty_reconciliation_is_a_noop() {
        assert!(IndexReconciliation::default().is_noop());
        for r in [
            IndexReconciliation {
                added: 1,
                ..Default::default()
            },
            IndexReconciliation {
                removed: 1,
                ..Default::default()
            },
            IndexReconciliation {
                repaired: 1,
                ..Default::default()
            },
            IndexReconciliation {
                failures: 1,
                ..Default::default()
            },
        ] {
            assert!(!r.is_noop(), "{r:?}");
        }
    }
}
