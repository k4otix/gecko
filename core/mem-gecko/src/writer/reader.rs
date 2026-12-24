//! Reads: Rust callers for the persisted substrate functions, the recall paths,
//! and the [`EpistemicReader`] implementation. The recency/ACT-R decay TypeQL
//! cannot express is layered on here.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, BitemporalPoint, Chunk, ConceptId, ContextBudget, DateTime, Embedder, EpistemicError,
    EpistemicReader, KnowledgeChange, MemId, RecallQuery, RowCountMismatch, RunContext,
    validate_vector,
};
use serde_json::Value;
use tracing::info;

use super::{MemWriter, Result, dedup_mapped, dt_field, f64_field, mint, required_str, str_field};
use crate::tql::{self, BELIEF_EMBEDDING_DIM};
use crate::vector_recall;

/// Maximum query characters recorded in `mem.recall` diagnostic events.
pub(crate) const MAX_LOGGED_QUERY_CHARS: usize = 256;

/// Truncates `text` to at most `max_chars` Unicode scalar values, returning the
/// prefix and whether characters were dropped.
pub(crate) fn truncate_query(text: &str, max_chars: usize) -> (&str, bool) {
    match text.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => (&text[..byte_idx], true),
        None => (text, false),
    }
}

/// Belief half-life for the recency-decay layer (one week). The decay layer applies
/// this single substrate-wide half-life to every item; per-item half-lives are not
/// currently read.
pub(super) const DEFAULT_HALF_LIFE_HOURS: f64 = 168.0;

/// The most that salience and recency add to a belief's similarity in the order of
/// vector recall, so they settle only close matches.
const MAX_RANK_BOOST: f64 = 0.05;

/// A similarity clamped to the cosine range `[-1, 1]` the schema's
/// `similarity-score` allows (an `f32` cosine can land just outside), or `None` when
/// it is not finite and so has no place in that range.
pub(super) fn finite_similarity(similarity: f32) -> Option<f32> {
    similarity.is_finite().then(|| similarity.clamp(-1.0, 1.0))
}

impl MemWriter {
    // ── Persisted-function readers ───────────────────────────────────────────

    /// `is-superseded($b)` — supersession lineage OR a retracted/superseded state.
    pub async fn is_superseded(&self, b: &MemId) -> Result<bool> {
        let (q, v, r) = tql::is_superseded_read(b);
        Ok(!self.graph.read(&q, &v, &r).await?.is_empty())
    }

    /// `gate($n,$aid,$now)` — `$n` holds at `$now` and is in `agent`'s scope. Every
    /// retrieved candidate passes through this. An actor with no `agent` node passes
    /// team and shared beliefs.
    pub async fn gate(&self, n: &MemId, agent: &ActorId, now: DateTime) -> Result<bool> {
        let (q, v, r) = tql::gate_read(n, agent, now);
        Ok(!self.graph.read(&q, &v, &r).await?.is_empty())
    }

    /// `contradicts($b1,$b2)` — the two beliefs share a `contradiction` hub.
    pub async fn contradicts(&self, b1: &MemId, b2: &MemId) -> Result<bool> {
        let (q, v, r) = tql::contradicts_read(b1, b2);
        Ok(!self.graph.read(&q, &v, &r).await?.is_empty())
    }

    /// `retrieval-score($m,$now)` with the **Rust-side recency/ACT-R decay layered
    /// on top** (TQL cannot express continuous half-life decay — see the function's
    /// header in `mem_functions.tql`). Returns `None` when the item lacks the decay
    /// attributes (base-activation/salience/last-access).
    pub async fn retrieval_score(&self, m: &MemId, now: DateTime) -> Result<Option<f64>> {
        let (q, v, r) = tql::retrieval_score_read(m, now);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(docs
            .first()
            .and_then(|d| f64_field(d, "s").map(|base| base * decay_of(d, now))))
    }

    /// `select-for-context($aid,$now)` — the gated + scored belief stream, with
    /// the Rust recency decay applied (the non-vector recall fallback source). An actor
    /// with no `agent` node reads team and shared beliefs.
    pub async fn select_for_context(
        &self,
        agent: &ActorId,
        now: DateTime,
    ) -> Result<Vec<(MemId, f64)>> {
        Ok(self
            .scored_for_context(agent, now)
            .await?
            .into_iter()
            .map(|(id, _, score)| (id, score))
            .collect())
    }

    /// [`select_for_context`](Self::select_for_context) with each belief's text.
    async fn scored_for_context(
        &self,
        agent: &ActorId,
        now: DateTime,
    ) -> Result<Vec<(MemId, String, f64)>> {
        let (q, v, r) = tql::select_for_context_read(agent, now);
        let docs = self.graph.read(&q, &v, &r).await?;
        docs.iter()
            .map(|d| {
                let base = f64_field(d, "score").unwrap_or(0.0);
                Ok((
                    MemId::new(required_str(d, "id")?),
                    str_field(d, "title"),
                    base * decay_of(d, now),
                ))
            })
            .collect()
    }

    /// `canonical-entity-at($rec, now)` — the transitive closure over **provable**
    /// resolutions that hold at the writer clock's now (probabilistic ones are never
    /// collapsed).
    pub async fn canonical_entity(&self, rec: &ConceptId) -> Result<Vec<ConceptId>> {
        let (q, v, r) = tql::canonical_entity_read(rec, self.clock.now());
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, ConceptId))
    }

    /// `retrieval-provenance-of($b)` — walks `informs-synthesis` (the retrieval
    /// ledger). This is the OTHER ledger: it is **not** reachable from
    /// `derivation-chain` (invariant 8 — two ledgers, never crossed).
    pub async fn retrieval_provenance_of(&self, b: &MemId) -> Result<Vec<MemId>> {
        let (q, v, r) = tql::retrieval_provenance_of_read(b);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }

    /// `canonical-entity-as-of($rec, $vt, $tt)` — the transitive closure over
    /// **provable** resolutions that, as recorded at system time `tt`, held at world
    /// time `vt`.
    pub async fn canonical_entity_as_of(
        &self,
        rec: &ConceptId,
        vt: DateTime,
        tt: DateTime,
    ) -> Result<Vec<ConceptId>> {
        let (q, v, r) = tql::canonical_entity_as_of_read(rec, vt, tt);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, ConceptId))
    }

    // ── Retrieval-provenance write path ──────────────────────────────────────

    /// Mints a stamped `retrieval-event` for a semantic recall, creates a `surfaced`
    /// edge (with similarity score, `was-used=false`) per returned chunk, and records
    /// `(event, returned chunk ids)` on the run's scratch so a later `assert_belief` in
    /// the same run can correlate by evidence overlap; `candidate-count` is the number
    /// of returned chunks.
    async fn record_retrieval(&self, ctx: &RunContext, returned: &[Chunk]) -> Result<()> {
        let ev_id = mint("mem/ep");
        let surfaced: Vec<(ConceptId, f32)> = returned
            .iter()
            .map(|c| (ConceptId(c.id.0.clone()), c.score))
            .collect();
        self.graph
            .write(&tql::retrieval_event_ops(
                ctx,
                &ev_id,
                "semantic",
                surfaced.len() as i64,
                &surfaced,
            ))
            .await
            .map_err(|e| match (&e, RowCountMismatch::from_error(&e)) {
                (EpistemicError::Storage(msg), Some(m)) => EpistemicError::Storage(format!(
                    "retrieval-event {} matched {} row(s): one of its candidates no longer exists; nothing was committed: {msg}",
                    ev_id.0, m.got
                )),
                _ => e,
            })?;
        let candidates: HashSet<ConceptId> = surfaced.into_iter().map(|(c, _)| c).collect();
        ctx.push_retrieval(ev_id, candidates);
        Ok(())
    }

    // ── Recall paths (invariant 8) ───────────────────────────────────────────

    /// As-of recall: the beliefs visible to the run's actor that `read` returns,
    /// newest start of the answering interval first and truncated to budget; an actor
    /// with no `agent` node reads team and shared beliefs. It never runs a vector
    /// search (present-state only).
    async fn recall_as_of(
        &self,
        ctx: &RunContext,
        read: tql::Read,
        budget: ContextBudget,
    ) -> Result<Vec<Chunk>> {
        let started = Instant::now();
        let (q, v, r) = read;
        let docs = self.graph.read(&q, &v, &r).await?;
        let chunks = docs
            .iter()
            .take(budget.max_chunks)
            .map(|d| {
                Ok(Chunk {
                    id: MemId::new(required_str(d, "id")?),
                    text: str_field(d, "title"),
                    score: 0.0,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        info!(
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            ranking = "time",
            k = budget.max_chunks as u64,
            hits = chunks.len() as u64,
            zero_hit = chunks.is_empty(),
            search_ms = started.elapsed().as_millis() as u64,
            "mem.recall"
        );
        Ok(chunks)
    }

    /// Present-state recall from TypeDB's vector search, as the writer's
    /// [`VectorRecall`](crate::VectorRecall) says. Every query matches only beliefs
    /// embedded by this embedder's model and gates them, all in one read transaction;
    /// the winning query's beliefs are ordered by [`rank_key`], then similarity, both
    /// descending, then id ascending, and truncated to budget. Only the returned
    /// chunks are recorded.
    async fn recall_vector(
        &self,
        ctx: &RunContext,
        emb: &Arc<dyn Embedder>,
        q: &RecallQuery,
        budget: ContextBudget,
    ) -> Result<Vec<Chunk>> {
        let now = ctx.occurred_at;
        let k = budget.max_chunks;
        // Embedding the query is CPU work (and may fetch the model when auto-fetch is
        // on): it runs on the blocking pool.
        let embed_started = Instant::now();
        let (emb, text) = (Arc::clone(emb), q.text.clone());
        let (qv, model) = tokio::task::spawn_blocking(move || {
            let qv = emb.embed_query(&text)?;
            validate_vector(&qv, BELIEF_EMBEDDING_DIM)?;
            Ok::<_, EpistemicError>((qv, emb.model_id().to_owned()))
        })
        .await
        .map_err(|e| EpistemicError::Index(format!("recall's query embedding failed: {e}")))??;
        let embed_ms = embed_started.elapsed().as_millis() as u64;

        let search_started = Instant::now();
        let (queries, vars, row) =
            vector_recall::queries(self.vector_recall, k, &qv, &model, &ctx.actor, now);
        let docs = self
            .graph
            .read_until(&queries, &vars, &row, k, "id")
            .await?;
        let search_ms = search_started.elapsed().as_millis() as u64;
        // A belief matching several rows keeps its highest key.
        let mut best: HashMap<String, (Chunk, f64)> = HashMap::new();
        for d in &docs {
            let id = required_str(d, "id")?;
            let Some(sim) = f64_field(d, "sim")
                .map(|s| s as f32)
                .and_then(finite_similarity)
            else {
                return Err(EpistemicError::Storage(format!(
                    "recall's vector search returned `{id}` with no finite similarity"
                )));
            };
            let act = f64_field(d, "act").unwrap_or(0.0) * decay_of(d, now);
            let key = rank_key(sim, act);
            if best
                .get(&id)
                .is_some_and(|(_, best_key)| best_key.total_cmp(&key).is_ge())
            {
                continue;
            }
            let chunk = Chunk {
                id: MemId(id.clone()),
                text: str_field(d, "title"),
                score: sim,
            };
            best.insert(id, (chunk, key));
        }
        let returned = ranked(best.into_values().collect(), k);
        let provenance_recorded = self.record_retrieval_provenance && !returned.is_empty();
        if provenance_recorded {
            self.record_retrieval(ctx, &returned).await?;
        }
        let top_score = returned.iter().map(|c| f64::from(c.score)).reduce(f64::max);
        let min_score = returned.iter().map(|c| f64::from(c.score)).reduce(f64::min);
        let (query_text, query_truncated) = truncate_query(&q.text, MAX_LOGGED_QUERY_CHARS);
        info!(
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            ranking = "similarity",
            mode = self.vector_recall.mode.as_str(),
            floor = self.vector_recall.floor,
            k = k as u64,
            hits = returned.len() as u64,
            zero_hit = returned.is_empty(),
            top_score = top_score,
            min_score = min_score,
            embed_ms = embed_ms,
            search_ms = search_ms,
            provenance_recorded = provenance_recorded,
            query_text = query_text,
            query_truncated = query_truncated,
            "mem.recall"
        );
        Ok(returned)
    }

    /// Non-vector present-state recall (no embedder): recent + salient +
    /// scoped beliefs via `select-for-context`, sorted by score descending, then id
    /// ascending.
    async fn recall_fallback(&self, ctx: &RunContext, budget: ContextBudget) -> Result<Vec<Chunk>> {
        let started = Instant::now();
        let now = ctx.occurred_at;
        let mut scored = self.scored_for_context(&ctx.actor, now).await?;
        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.0.cmp(&b.0.0)));
        let chunks: Vec<Chunk> = scored
            .into_iter()
            .take(budget.max_chunks)
            .map(|(id, text, _)| Chunk {
                id,
                text,
                score: 0.0,
            })
            .collect();
        info!(
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            ranking = "salience",
            k = budget.max_chunks as u64,
            hits = chunks.len() as u64,
            zero_hit = chunks.is_empty(),
            search_ms = started.elapsed().as_millis() as u64,
            "mem.recall"
        );
        Ok(chunks)
    }
}

#[async_trait]
impl EpistemicReader for MemWriter {
    async fn recall(
        &self,
        ctx: &RunContext,
        q: RecallQuery,
        budget: ContextBudget,
    ) -> Result<Vec<Chunk>> {
        if budget.max_chunks == 0 {
            return Ok(Vec::new());
        }
        // Either time set ⇒ temporal path, with no vector search (invariant 8).
        // `as_of` alone is current knowledge about it, `known_at` alone is as known
        // then about then, and both read world time `as_of` as recorded at `known_at`.
        let as_of_read = (q.as_of.is_some() || q.known_at.is_some()).then(|| {
            let point = BitemporalPoint::resolve(q.as_of, q.known_at, ctx.occurred_at);
            tql::believed_chunks_read(point, &ctx.actor)
        });
        if let Some(read) = as_of_read {
            return self.recall_as_of(ctx, read, budget).await;
        }
        // Present-state: TypeDB's vector search with an embedder, else the
        // non-vector fallback.
        match &self.embedder {
            Some(emb) => self.recall_vector(ctx, emb, &q, budget).await,
            None => self.recall_fallback(ctx, budget).await,
        }
    }

    async fn derivation_chain(&self, b: MemId) -> Result<Vec<MemId>> {
        // Walks `derivation` ONLY — never the retrieval ledger (invariant 8).
        let (q, v, r) = tql::derivation_chain_read(&b);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }

    async fn believed_at(&self, ctx: &RunContext, at: DateTime) -> Result<Vec<MemId>> {
        // Temporal path; no vector search (invariant 8).
        let (q, v, r) =
            tql::believed_chunks_read(BitemporalPoint::AsOf { valid_at: at }, &ctx.actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }

    async fn believed_as_of(
        &self,
        ctx: &RunContext,
        vt: DateTime,
        tt: DateTime,
    ) -> Result<Vec<MemId>> {
        // Temporal path; no vector search (invariant 8).
        let (q, v, r) = tql::believed_chunks_read(
            BitemporalPoint::AsRecorded {
                valid_at: vt,
                recorded_at: tt,
            },
            &ctx.actor,
        );
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }

    async fn knowledge_diff(
        &self,
        ctx: &RunContext,
        vt: DateTime,
        tt: DateTime,
    ) -> Result<Vec<(MemId, KnowledgeChange)>> {
        let (q, v, r) = tql::knowledge_diff_read(vt, tt, &ctx.actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        let mut diff = docs
            .iter()
            .map(|d| {
                let change = match required_str(d, "change")?.as_str() {
                    "dropped" => KnowledgeChange::Dropped,
                    "added" => KnowledgeChange::Added,
                    other => {
                        return Err(EpistemicError::Storage(format!(
                            "knowledge-diff returned an unknown change `{other}`"
                        )));
                    }
                };
                Ok((MemId::new(required_str(d, "id")?), change))
            })
            .collect::<Result<Vec<_>>>()?;
        diff.sort_by(|a, b| a.0.0.cmp(&b.0.0));
        diff.dedup();
        Ok(diff)
    }

    async fn blast_radius(&self, retracted: MemId) -> Result<Vec<MemId>> {
        let (q, v, r) = tql::blast_radius_read(&retracted);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }
}

/// The key vector recall orders by: the similarity `sim` plus a boost of at most
/// [`MAX_RANK_BOOST`] from `act`, the belief's salience and activation decayed by age.
/// The schema puts no range on salience or activation, so the boost is clamped, and a
/// non-finite `act` adds nothing.
fn rank_key(sim: f32, act: f64) -> f64 {
    let act = if act.is_finite() { act } else { 0.0 };
    f64::from(sim) + MAX_RANK_BOOST * (act / 2.0).clamp(0.0, 1.0)
}

/// `scored` ordered by key, then similarity, both descending, then id ascending, and
/// truncated to `k`.
fn ranked(mut scored: Vec<(Chunk, f64)>, k: usize) -> Vec<Chunk> {
    scored.sort_by(|(a, a_key), (b, b_key)| {
        b_key
            .total_cmp(a_key)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.id.0.cmp(&b.id.0))
    });
    scored.into_iter().take(k).map(|(c, _)| c).collect()
}

/// The ACT-R-style continuous recency multiplier `0.5^(age_hours / half_life)`.
/// Lives in Rust because TypeQL 3.12 cannot do duration→scalar / ln / pow.
pub(super) fn recency_decay(last_access: DateTime, now: DateTime, half_life_hours: f64) -> f64 {
    let age_secs = (now - last_access).num_seconds() as f64;
    if age_secs <= 0.0 {
        return 1.0;
    }
    0.5_f64.powf((age_secs / 3600.0) / half_life_hours)
}

/// Decay factor for a fetched row carrying `la` (last-access); `1.0` if absent.
fn decay_of(d: &Value, now: DateTime) -> f64 {
    match dt_field(d, "la") {
        Some(la) => recency_decay(la, now, DEFAULT_HALF_LIFE_HOURS),
        None => 1.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn truncate_query_respects_char_boundaries_and_limit() {
        assert_eq!(truncate_query("", 4), ("", false));
        assert_eq!(truncate_query("abcd", 4), ("abcd", false));
        assert_eq!(truncate_query("abcde", 4), ("abcd", true));
        // Multi-byte UTF-8 characters never panic or split mid-codepoint.
        assert_eq!(truncate_query("αβγδε", 3), ("αβγ", true));
        assert_eq!(truncate_query("🦀🚀✨", 3), ("🦀🚀✨", false));
        assert_eq!(truncate_query("🦀🚀✨🔥", 2), ("🦀🚀", true));
    }

    #[test]
    fn rank_key_adds_a_twentieth_of_half_the_activation() {
        for (act, want) in [
            (1.95, 0.54875),
            (1.0, 0.525),
            (3.0, 0.55),
            (-1.0, 0.5),
            (f64::NAN, 0.5),
            (f64::INFINITY, 0.5),
            (f64::NEG_INFINITY, 0.5),
        ] {
            assert_eq!(rank_key(0.5, act), want, "act {act}");
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn rank_key_boosts_by_at_most_a_twentieth(sim in -1.0f32..=1.0, act in any::<f64>()) {
            let (s, key) = (f64::from(sim), rank_key(sim, act));
            prop_assert!(s <= key && key <= s + 0.05, "{s} {act} {key}");
        }
    }
}
