//! Belief and episode writes: the [`EpistemicWriter`] implementation and its
//! invariant-7 guards.

use std::sync::Arc;

use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, AnomalyId, BeliefDraft, BeliefState, ConceptId, DateTime, DerivationMethod,
    EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter, FilterMeta, GraphWrite, MemId,
    Outcome, RowCountMismatch, RunContext, Visibility,
};

use super::{MemWriter, Result, dedup_ids, mint, str_field};
use crate::tql;

/// The ops that write one belief, with the indices of the ops that must each
/// affect exactly one row.
pub(super) struct BeliefOps {
    pub(super) ops: Vec<GraphWrite>,
    /// The derivation op's index, when the belief has evidence.
    pub(super) derivation: Option<usize>,
    /// The retrieval-provenance link ops.
    pub(super) provenance: Vec<ProvenanceOp>,
}

/// A retrieval-provenance link op: `informs-synthesis` from `event` to the belief
/// when `item` is `None`, else the `was-used` flip on `event`'s `surfaced` edge to
/// `item`.
pub(super) struct ProvenanceOp {
    pub(super) index: usize,
    pub(super) event: MemId,
    pub(super) item: Option<MemId>,
}

impl MemWriter {
    /// Reads the stored `entrenchment` tier of a belief visible to `actor`
    /// (invariant-7 supersede guard input). `None` when the belief is absent, not
    /// visible to `actor`, or carries no entrenchment attribute.
    async fn read_entrenchment(&self, b: &MemId, actor: &ActorId) -> Result<Option<String>> {
        let (q, v, r) = tql::read_entrenchment_read(b, actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        Ok(docs
            .first()
            .map(|d| str_field(d, "e"))
            .filter(|s| !s.is_empty()))
    }

    /// The ops that write belief `id`: the belief with its run and actor stamps, its
    /// derivation from `evidence`, and, when retrieval provenance is on, its links to
    /// the run's retrievals whose candidates overlap that evidence.
    pub(super) fn belief_ops(
        &self,
        ctx: &RunContext,
        b: &BeliefDraft,
        id: &MemId,
        evidence: &[MemId],
        method: DerivationMethod,
    ) -> BeliefOps {
        let mut ops = tql::insert_belief_ops(ctx, b, id, tql::entrenchment_for(method));
        let derivation =
            tql::derivation_op(id, &ctx.actor, evidence, method, b.confidence).map(|deriv| {
                ops.push(deriv);
                ops.len() - 1
            });
        // Correlate this belief with the run's prior semantic retrievals by
        // evidence overlap (auto-linked; the agent passes nothing). Same transaction
        // as the belief so the retrieval-provenance axis lands atomically with it.
        let mut provenance = Vec::new();
        if self.record_retrieval_provenance {
            let matched = ctx.matched_retrievals(evidence);
            for (ev, used) in &matched {
                provenance.push(ProvenanceOp {
                    index: ops.len(),
                    event: ev.clone(),
                    item: None,
                });
                ops.push(tql::informs_synthesis_op(ev, id));
                for item in used {
                    provenance.push(ProvenanceOp {
                        index: ops.len(),
                        event: ev.clone(),
                        item: Some(item.clone()),
                    });
                    ops.push(tql::set_was_used_op(ev, item));
                }
            }
            // Only semantic retrievals are recorded today ⇒ single method or none.
            let provenance = if matched.is_empty() {
                "none"
            } else {
                "semantic"
            };
            ops.push(tql::set_retrieval_provenance_op(id, provenance));
        }
        BeliefOps {
            ops,
            derivation,
            provenance,
        }
    }
}

/// Rewrites a row-count mismatch on a retrieval-provenance op of belief `id` into an
/// error naming that op's retrieval-event and the belief or item it links; any other
/// error is returned unchanged.
pub(super) fn name_missing_provenance(
    err: EpistemicError,
    provenance: &[ProvenanceOp],
    id: &MemId,
) -> EpistemicError {
    match (&err, RowCountMismatch::from_error(&err)) {
        (EpistemicError::Storage(msg), Some(m)) => {
            let Some(p) = provenance.iter().find(|p| p.index == m.op) else {
                return err;
            };
            let link = match &p.item {
                None => format!(
                    "informs-synthesis from retrieval-event {} to belief {}",
                    p.event.0, id.0
                ),
                Some(item) => format!(
                    "was-used on the surfaced edge from retrieval-event {} to item {}",
                    p.event.0, item.0
                ),
            };
            EpistemicError::Storage(format!(
                "{link} matched {} row(s); exactly one is required; nothing was committed: {msg}",
                m.got
            ))
        }
        _ => err,
    }
}

/// Rewrites a row-count mismatch on op `at` into an error saying no `kind` matches
/// one of `ids`; any other error is returned unchanged.
fn name_missing_ids(
    err: EpistemicError,
    at: Option<usize>,
    what: &str,
    kind: &str,
    ids: &[&MemId],
) -> EpistemicError {
    match (&err, RowCountMismatch::from_error(&err)) {
        (EpistemicError::Storage(msg), Some(m)) if Some(m.op) == at => {
            let ids = ids
                .iter()
                .map(|id| id.0.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            EpistemicError::Storage(format!(
                "{what} matched {} row(s): no {kind} matches one of [{ids}]; nothing was committed: {msg}",
                m.got
            ))
        }
        _ => err,
    }
}

/// Rewrites a row-count mismatch on the derivation op of belief `id` (index
/// `derivation`, from [`MemWriter::belief_ops`]) into an error naming `evidence`; any
/// other error is returned unchanged.
pub(super) fn name_missing_evidence(
    err: EpistemicError,
    derivation: Option<usize>,
    id: &MemId,
    evidence: &[MemId],
) -> EpistemicError {
    let ids: Vec<&MemId> = evidence.iter().collect();
    name_missing_ids(
        err,
        derivation,
        &format!("derivation of {}", id.0),
        "memory item visible to the caller",
        &ids,
    )
}

#[async_trait]
impl EpistemicWriter for MemWriter {
    async fn observe(&self, ctx: &RunContext, ep: EpisodeDraft) -> Result<MemId> {
        let id = mint("mem/ep");
        // AUTHORITATIVE: commit the episode (both times + run/actor stamp) first.
        self.graph.write(&tql::observe_ops(ctx, &ep, &id)).await?;
        // Best-effort index after commit.
        let meta = FilterMeta {
            owner: ctx.actor.clone(),
            visibility: Visibility::Private,
            belief_state: BeliefState::Asserted,
            valid_from: ctx.occurred_at,
        };
        self.best_effort_index(&id, &ep.text, meta).await;
        Ok(id)
    }

    async fn assert_belief(
        &self,
        ctx: &RunContext,
        b: BeliefDraft,
        evidence: &[MemId],
        method: DerivationMethod,
    ) -> Result<MemId> {
        validate_confidence(b.confidence, Some(method))?;
        let id = mint("mem/bel");
        // AUTHORITATIVE: belief + provenance stamp + (evidence⇒derivation) commit first.
        let BeliefOps {
            ops,
            derivation,
            provenance,
        } = self.belief_ops(ctx, &b, &id, evidence, method);
        self.graph.write(&ops).await.map_err(|e| {
            let e = name_missing_evidence(e, derivation, &id, evidence);
            name_missing_provenance(e, &provenance, &id)
        })?;
        // Best-effort embed + upsert; a failure warns and never fails the write.
        let meta = self.belief_meta(&b, ctx, BeliefState::Asserted);
        self.best_effort_index(&id, &b.text, meta).await;
        Ok(id)
    }

    async fn supersede(
        &self,
        ctx: &RunContext,
        old: MemId,
        new: BeliefDraft,
        reason: &str,
    ) -> Result<MemId> {
        validate_confidence(new.confidence, None)?;
        // Invariant 7 entrenchment guard: a lower-entrenchment belief is STRUCTURALLY
        // forbidden from superseding a higher-entrenchment one. Read the OLD belief's
        // entrenchment; the NEW belief's entrenchment is its explicit tier when the
        // draft carries one, else it INHERITS the old belief's tier (a revision
        // preserves entrenchment) — falling back to "inferred" only when the old tier
        // is unknown. Reject (writing NOTHING) when the new tier ranks below the old.
        let old_entrenchment = self.read_entrenchment(&old, &ctx.actor).await?;
        let new_entrenchment: &str = match new.entrenchment {
            Some(e) => e.as_str(),
            None => old_entrenchment.as_deref().unwrap_or("inferred"),
        };
        if let Some(old_ent) = &old_entrenchment
            && tql::entrenchment_rank(new_entrenchment) < tql::entrenchment_rank(old_ent)
        {
            return Err(EpistemicError::EntrenchmentViolation(format!(
                "a '{new_entrenchment}' belief cannot supersede a more-entrenched \
                     '{old_ent}' belief (invariant 7)"
            )));
        }
        let new_id = mint("mem/bel");
        // AUTHORITATIVE: new belief + supersession lineage + old→superseded commit
        // first. The world changed at `eff`: old's interval that contains it is
        // truncated there, and its intervals from `eff` on are closed.
        let eff = ctx.occurred_at;
        let mut ops = tql::insert_belief_ops(ctx, &new, &new_id, new_entrenchment);
        let first_supersession = ops.len();
        ops.extend(tql::supersession_ops(
            &ctx.actor, &old, &new_id, reason, eff,
        ));
        let refused = match self.graph.write(&ops).await {
            Ok(_) => None,
            Err(e) => match RowCountMismatch::from_error(&e) {
                Some(m) if m.op >= first_supersession + tql::SUPERSESSION_LINK_OP => Some(e),
                _ => return Err(e),
            },
        };
        if let Some(e) = refused {
            let why = self.refusal_reason(&old, &ctx.actor, Some(eff)).await?;
            return Err(refusal(&e, "supersede", &old, why));
        }
        // Best-effort: drop the old vector and index the new one in one hook.
        let meta = self.belief_meta(&new, ctx, BeliefState::Asserted);
        self.best_effort_replace(ConceptId(old.0.clone()), &new_id, &new.text, meta)
            .await;
        Ok(new_id)
    }

    async fn retract(
        &self,
        ctx: &RunContext,
        id: MemId,
        reason: Option<&str>,
    ) -> Result<Vec<MemId>> {
        let ops = tql::retraction_ops(ctx, &id, reason);
        if let Err(e) = self.graph.write(&ops).await {
            return match RowCountMismatch::from_error(&e) {
                Some(m) if m.op >= tql::RETRACTION_LINK_OP => {
                    let why = self.refusal_reason(&id, &ctx.actor, None).await?;
                    Err(refusal(&e, "retract", &id, why))
                }
                _ => Err(e),
            };
        }
        self.best_effort_remove(ConceptId(id.0.clone())).await;
        let (q, v, r) = tql::visible_blast_radius_read(&id, &ctx.actor, ctx.occurred_at);
        let docs = self.graph.read(&q, &v, &r).await.map_err(|e| {
            EpistemicError::Storage(format!(
                "retract of {} committed; reading its blast radius failed: {e}",
                id.0
            ))
        })?;
        let mut radius = dedup_ids(&docs);
        radius.sort();
        Ok(radius.into_iter().map(MemId).collect())
    }

    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<AnomalyId> {
        if claims.len() < 2 {
            return Err(EpistemicError::InvalidInput(
                "contest requires at least two claims".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        if let Some(dup) = claims.iter().find(|c| !seen.insert(&c.0)) {
            return Err(EpistemicError::InvalidInput(format!(
                "contest names claim {} more than once",
                dup.0
            )));
        }
        let anomaly = mint("mem/anom");
        let ops = tql::contest_ops(ctx, &anomaly, claims);
        let last = ops.len() - 1;
        let ids: Vec<&MemId> = claims.iter().collect();
        self.graph.write(&ops).await.map_err(|e| {
            name_missing_ids(
                e,
                Some(last),
                "contest",
                "belief visible to the caller",
                &ids,
            )
        })?;
        Ok(AnomalyId(anomaly.0))
    }

    async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: MemId,
        assumptions: &[MemId],
    ) -> Result<()> {
        if assumptions.is_empty() {
            return Err(EpistemicError::InvalidInput(
                "rests_on requires at least one assumption".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        if let Some(dup) = assumptions.iter().find(|a| !seen.insert(&a.0)) {
            return Err(EpistemicError::InvalidInput(format!(
                "rests_on names assumption {} more than once",
                dup.0
            )));
        }
        if assumptions.contains(&resting) {
            return Err(EpistemicError::InvalidInput(format!(
                "rests_on: {} cannot rest on itself",
                resting.0
            )));
        }
        let ops = tql::rests_on_ops(ctx, &resting, assumptions);
        let last = ops.len() - 1;
        let ids: Vec<&MemId> = std::iter::once(&resting).chain(assumptions).collect();
        self.graph.write(&ops).await.map_err(|e| {
            name_missing_ids(
                e,
                Some(last),
                "rests_on",
                "memory item visible to the caller",
                &ids,
            )
        })?;
        Ok(())
    }

    async fn record_prediction(&self, _ctx: &RunContext, b: MemId, p: f64) -> Result<()> {
        if !(0.0..=1.0).contains(&p) {
            return Err(EpistemicError::InvalidInput(format!(
                "predicted probability must be a number in [0.0, 1.0], got {p}"
            )));
        }
        self.graph
            .write(&[tql::record_prediction_op(&b, p)])
            .await
            .map_err(|e| match (&e, RowCountMismatch::from_error(&e)) {
                (EpistemicError::Storage(msg), Some(m)) if m.op == 0 => {
                    EpistemicError::Storage(format!(
                        "record_prediction matched {} row(s): belief {} does not exist or already has an open prediction; nothing was committed: {msg}",
                        m.got, b.0
                    ))
                }
                _ => e,
            })?;
        Ok(())
    }

    async fn resolve_prediction(&self, ctx: &RunContext, b: MemId, outcome: Outcome) -> Result<()> {
        let ep_id = mint("mem/ep");
        let oc = match outcome {
            Outcome::Confirmed => "confirmed",
            Outcome::Refuted => "refuted",
            Outcome::Inconclusive => "inconclusive",
        };
        let ops = tql::resolve_prediction_ops(ctx, &b, &ep_id, oc);
        let link = ops.len() - 1;
        self.graph
            .write(&ops)
            .await
            .map_err(|e| match (&e, RowCountMismatch::from_error(&e)) {
                (EpistemicError::Storage(msg), Some(m)) if m.op == link => {
                    EpistemicError::Storage(format!(
                        "resolve_prediction of {} matched {} open prediction(s); exactly one is required; nothing was committed: {msg}",
                        b.0, m.got
                    ))
                }
                _ => e,
            })?;
        // Best-effort index after commit, as `observe` indexes its episodes.
        let meta = FilterMeta {
            owner: ctx.actor.clone(),
            visibility: Visibility::Private,
            belief_state: BeliefState::Asserted,
            valid_from: ctx.occurred_at,
        };
        self.best_effort_index(&ep_id, &tql::resolution_title(oc), meta)
            .await;
        Ok(())
    }

    /// `MemWriter` is both writer and [`EpistemicReader`], so hand it back as one:
    /// this is what lets the host wire the sandbox `mem.recall` reader bridge from
    /// the same object (and share the per-run scratch for retrieval correlation).
    fn as_epistemic_reader(self: Arc<Self>) -> Option<Arc<dyn EpistemicReader>> {
        Some(self)
    }
}

/// Why a supersede or retract of a belief was refused at its link op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The belief is missing, not asserted, or not visible to the caller.
    NotCurrent,
    /// A currently believed row of the belief was recorded after the write's stamp.
    ClockSkew,
    /// A world change's effective time lies outside every current row of the belief.
    Window(DateTime),
}

impl MemWriter {
    /// Re-reads belief `id` after its link op
    /// matched no row and words the refusal, in this order: not a current belief
    /// visible to `actor`; then, when `eff` is given, a world change at `eff` that the
    /// belief does not hold at; otherwise clock skew, the one condition left.
    async fn refusal_reason(
        &self,
        id: &MemId,
        actor: &ActorId,
        eff: Option<DateTime>,
    ) -> Result<Refusal> {
        let (q, v, r) = tql::current_visible_belief_read(id, actor);
        if self.graph.read(&q, &v, &r).await?.is_empty() {
            return Ok(Refusal::NotCurrent);
        }
        if let Some(eff) = eff {
            let (q, v, r) = tql::holds_at_read(id, eff);
            if self.graph.read(&q, &v, &r).await?.is_empty() {
                return Ok(Refusal::Window(eff));
            }
        }
        Ok(Refusal::ClockSkew)
    }
}

/// The error for a `verb` of belief `id` refused at its link op, worded by `why`.
fn refusal(err: &EpistemicError, verb: &str, id: &MemId, why: Refusal) -> EpistemicError {
    let msg = match err {
        EpistemicError::Storage(msg) => msg.as_str(),
        _ => "",
    };
    let reason = match why {
        Refusal::NotCurrent => "not a current belief visible to the caller".to_string(),
        Refusal::ClockSkew => format!(
            "a currently believed interval of {} was recorded after this write's clock (clock skew)",
            id.0
        ),
        Refusal::Window(eff) => format!(
            "{} does not hold at the effective time {}; use mode correction",
            id.0,
            eff.to_rfc3339()
        ),
    };
    EpistemicError::Storage(format!(
        "{verb} of {}: {reason}; nothing was committed: {msg}",
        id.0
    ))
}

/// Rejects a confidence that is not a number in `[0.0, 1.0]`, and a confidence of
/// 1.0 from a probabilistic derivation method (invariant 7).
pub(super) fn validate_confidence(
    confidence: Option<f64>,
    method: Option<DerivationMethod>,
) -> Result<()> {
    let Some(c) = confidence else {
        return Ok(());
    };
    if !(0.0..=1.0).contains(&c) {
        return Err(EpistemicError::InvalidInput(format!(
            "confidence must be a number in [0.0, 1.0], got {c}"
        )));
    }
    if let Some(m) = method
        && m.probabilistic()
        && c >= 1.0
    {
        return Err(EpistemicError::InvalidInput(format!(
            "a '{}' belief must carry confidence below 1.0 (invariant 7)",
            m.as_str()
        )));
    }
    Ok(())
}
