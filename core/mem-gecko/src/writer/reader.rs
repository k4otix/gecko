//! Reads: Rust callers for the persisted substrate functions, the recall paths,
//! and the [`EpistemicReader`] implementation. The recency/ACT-R decay TypeQL
//! cannot express is layered on here.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, BeliefState, BitemporalPoint, Chunk, ConceptId, ContextBudget, DateTime, Embedder,
    EpistemicError, EpistemicReader, FilterMeta, KnowledgeChange, MemId, RecallQuery,
    RowCountMismatch, RunContext, SemanticIndex, Visibility, validate_vector,
};
use serde_json::Value;

use super::{MemWriter, Result, dedup_mapped, dt_field, f64_field, mint, required_str, str_field};
use crate::tql::{self, BELIEF_EMBEDDING_DIM};
use crate::vector_recall;

/// Belief half-life for the recency-decay layer (one week). The decay layer applies
/// this single substrate-wide half-life to every item; per-item half-lives are not
/// currently read.
pub(super) const DEFAULT_HALF_LIFE_HOURS: f64 = 168.0;

/// An index similarity clamped to the cosine range `[-1, 1]` the schema's
/// `similarity-score` allows (the index's f32 `1 - distance` can land just outside),
/// or `None` when it is not finite and so has no place in that range.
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
    /// with no `agent` node reads team and shared beliefs. It **never touches the
    /// index** (present-state only).
    async fn recall_as_of(&self, read: tql::Read, budget: ContextBudget) -> Result<Vec<Chunk>> {
        let (q, v, r) = read;
        let docs = self.graph.read(&q, &v, &r).await?;
        docs.iter()
            .take(budget.max_chunks)
            .map(|d| {
                Ok(Chunk {
                    id: MemId::new(required_str(d, "id")?),
                    text: str_field(d, "title"),
                    score: 0.0,
                })
            })
            .collect()
    }

    /// Index-seeded present-state recall: the ANN generates candidates, then every
    /// distinct candidate is fetched authoritatively and gated in one read (invariant 8,
    /// the crux). Hits are ordered by rank, then similarity, both descending, then id
    /// ascending, and truncated to budget; only the returned chunks are recorded.
    async fn recall_indexed(
        &self,
        ctx: &RunContext,
        emb: &Arc<dyn Embedder>,
        idx: &Arc<dyn SemanticIndex>,
        q: &RecallQuery,
        budget: ContextBudget,
    ) -> Result<Vec<Chunk>> {
        let now = ctx.occurred_at;
        let pre = FilterMeta {
            owner: ctx.actor.clone(),
            visibility: Visibility::Private,
            belief_state: BeliefState::Asserted,
            valid_from: now,
        };
        // Over-fetch (k*4) so gating has candidates to survive on.
        let k = budget.max_chunks.saturating_mul(4);
        // Embedding the query (BGE query-prefix path) and the ANN search are CPU work
        // under the index's lock: one blocking task runs both.
        let (emb, idx, text) = (Arc::clone(emb), Arc::clone(idx), q.text.clone());
        let cand = tokio::task::spawn_blocking(move || {
            let qv = emb.embed_query(&text)?;
            idx.query(&qv, k, &pre) // ids + similarity scores
        })
        .await
        .map_err(|e| {
            EpistemicError::Index(format!("recall's embed and index query failed: {e}"))
        })??;

        // One similarity per distinct candidate id; a repeated id keeps its highest.
        // A candidate scored with a non-finite similarity is dropped.
        let mut similarity: HashMap<String, f32> = HashMap::new();
        for (cid, raw) in cand {
            let Some(sim) = finite_similarity(raw) else {
                tracing::warn!(id = %cid.0, similarity = raw, "recall dropped a candidate the index scored with a non-finite similarity");
                continue;
            };
            similarity
                .entry(cid.0)
                .and_modify(|s| *s = s.max(sim))
                .or_insert(sim);
        }
        if similarity.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = similarity.keys().cloned().collect();

        // AUTHORITATIVE fetch + gate of every candidate in one snapshot. An
        // ANN-surfaced but gated-out id yields no document and is dropped.
        let (query, vars, rows) = tql::gated_candidates_query(&ctx.actor, now, &ids);
        let docs = self.graph.read_rows(&query, &vars, &rows).await?;
        // A candidate matching several rows keeps its highest rank.
        let mut best: HashMap<String, (Chunk, f64)> = HashMap::new();
        for d in &docs {
            let id = required_str(d, "id")?;
            let sim = *similarity.get(&id).ok_or_else(|| {
                EpistemicError::Storage(format!("recall fetched a non-candidate `{id}`"))
            })?;
            let rank = f64_field(d, "act").unwrap_or(0.0) * decay_of(d, now);
            if best
                .get(&id)
                .is_some_and(|(_, r)| r.total_cmp(&rank).is_ge())
            {
                continue;
            }
            let chunk = Chunk {
                id: MemId(id.clone()),
                text: str_field(d, "title"),
                score: sim,
            };
            best.insert(id, (chunk, rank));
        }
        let returned = ranked(best.into_values().collect(), budget.max_chunks);

        // Record the retrieval as episodic provenance (authoritative, stamped) —
        // DISTINCT from the best-effort index upsert. Gated by config; off ⇒ no
        // retrieval-events, no flags (no-drag preserved).
        if self.record_retrieval_provenance && !returned.is_empty() {
            self.record_retrieval(ctx, &returned).await?;
        }
        Ok(returned)
    }

    /// Present-state recall from TypeDB's vector search, as the writer's
    /// [`VectorRecall`](crate::VectorRecall) says. Every query matches only beliefs
    /// embedded by this embedder's model and gates them, all in one read transaction;
    /// the winning query's beliefs are ordered by rank, then similarity, both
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
        let (emb, text) = (Arc::clone(emb), q.text.clone());
        let (qv, model) = tokio::task::spawn_blocking(move || {
            let qv = emb.embed_query(&text)?;
            validate_vector(&qv, BELIEF_EMBEDDING_DIM)?;
            Ok::<_, EpistemicError>((qv, emb.model_id().to_owned()))
        })
        .await
        .map_err(|e| EpistemicError::Index(format!("recall's query embedding failed: {e}")))??;

        let (queries, vars, row) =
            vector_recall::queries(self.vector_recall, k, &qv, &model, &ctx.actor, now);
        let docs = self
            .graph
            .read_until(&queries, &vars, &row, k, "id")
            .await?;
        // A belief matching several rows keeps its highest rank.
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
            let rank = f64_field(d, "act").unwrap_or(0.0) * decay_of(d, now);
            if best
                .get(&id)
                .is_some_and(|(_, r)| r.total_cmp(&rank).is_ge())
            {
                continue;
            }
            let chunk = Chunk {
                id: MemId(id.clone()),
                text: str_field(d, "title"),
                score: sim,
            };
            best.insert(id, (chunk, rank));
        }
        let returned = ranked(best.into_values().collect(), k);
        if self.record_retrieval_provenance && !returned.is_empty() {
            self.record_retrieval(ctx, &returned).await?;
        }
        Ok(returned)
    }

    /// Non-vector present-state recall (no index / NoopIndex): recent + salient +
    /// scoped beliefs via `select-for-context`, sorted by score descending, then id
    /// ascending.
    async fn recall_fallback(&self, ctx: &RunContext, budget: ContextBudget) -> Result<Vec<Chunk>> {
        let now = ctx.occurred_at;
        let mut scored = self.scored_for_context(&ctx.actor, now).await?;
        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.0.cmp(&b.0.0)));
        Ok(scored
            .into_iter()
            .take(budget.max_chunks)
            .map(|(id, text, _)| Chunk {
                id,
                text,
                score: 0.0,
            })
            .collect())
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
        // Either time set ⇒ temporal path; SKIP the index entirely (invariant 8).
        // `as_of` alone is current knowledge about it, `known_at` alone is as known
        // then about then, and both read world time `as_of` as recorded at `known_at`.
        let as_of_read = (q.as_of.is_some() || q.known_at.is_some()).then(|| {
            let point = BitemporalPoint::resolve(q.as_of, q.known_at, ctx.occurred_at);
            tql::believed_chunks_read(point, &ctx.actor)
        });
        if let Some(read) = as_of_read {
            return self.recall_as_of(read, budget).await;
        }
        // Present-state: TypeDB's vector search with an embedder alone, index-seeded
        // with an embedder and an index, else the non-vector fallback.
        match (&self.embedder, &self.index) {
            (Some(emb), None) => self.recall_vector(ctx, emb, &q, budget).await,
            (Some(emb), Some(idx)) => self.recall_indexed(ctx, emb, idx, &q, budget).await,
            _ => self.recall_fallback(ctx, budget).await,
        }
    }

    async fn derivation_chain(&self, b: MemId) -> Result<Vec<MemId>> {
        // Walks `derivation` ONLY — never the retrieval ledger (invariant 8).
        let (q, v, r) = tql::derivation_chain_read(&b);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(dedup_mapped(&docs, MemId))
    }

    async fn believed_at(&self, ctx: &RunContext, at: DateTime) -> Result<Vec<MemId>> {
        // Temporal path; the index is NEVER consulted (invariant 8).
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
        // Temporal path; the index is NEVER consulted (invariant 8).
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

/// `scored` ordered by rank, then similarity, both descending, then id ascending, and
/// truncated to `k`.
fn ranked(mut scored: Vec<(Chunk, f64)>, k: usize) -> Vec<Chunk> {
    scored.sort_by(|(a, ar), (b, br)| {
        br.total_cmp(ar)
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
