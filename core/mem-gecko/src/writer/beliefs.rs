//! Belief and episode writes: the [`EpistemicWriter`] implementation and its
//! invariant-7 guards.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use gecko_extension_api::validation;
use gecko_extension_api::{
    ActorId, AnomalyId, BeliefDraft, BeliefState, Carry, DateTime, DerivationMethod, EndedBelief,
    EndedState, Entrenchment, EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter,
    GraphWrite, MemId, MissingIds, Outcome, RowCountMismatch, RunContext, SupersedeMode,
    Superseded, Visibility, WritePolicy,
};
use tracing::{info, warn};

use super::edges::{WrittenEdges, name_failing_edge};
use super::{MemWriter, Result, dedup_ids, dt_field, mint, required_str, str_field};
use crate::belief_edge::is_domain_relation;
use crate::reads::{state_of, sub_strings, widest_visibility};
use crate::tql;

/// Short machine-readable tag for an [`EpistemicError`] variant in structured logs.
pub(crate) fn epistemic_error_kind(err: &EpistemicError) -> &'static str {
    match err {
        EpistemicError::Storage(_) => "storage",
        EpistemicError::Unreachable(_) => "unreachable",
        EpistemicError::Embedding(_) => "embedding",
        EpistemicError::Index(_) => "index",
        EpistemicError::InvalidInput(_) => "invalid_input",
        EpistemicError::NotFound { .. } => "not_found",
        EpistemicError::Refused { .. } => "refused",
        EpistemicError::EntrenchmentViolation(_) => "entrenchment_violation",
        EpistemicError::Contended(_) => "contended",
        EpistemicError::Parse(_) => "parse",
        EpistemicError::SchemaMismatch { .. } => "schema_mismatch",
    }
}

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

/// What a committed retraction reports: the visible current beliefs that rest on
/// the retracted one, or the error that kept them from being read.
#[derive(Debug)]
pub struct RetractReport {
    /// The blast radius, read after the retraction committed.
    pub radius: Result<Vec<MemId>>,
}

impl MemWriter {
    /// The entrenchment tier of belief `id` as `actor` sees it, for integration tests:
    /// `None` when the belief is absent, not visible to `actor`, or has no readable tier.
    #[doc(hidden)]
    pub async fn entrenchment_of(
        &self,
        id: &MemId,
        actor: &ActorId,
    ) -> Result<Option<Entrenchment>> {
        Ok(self
            .read_old_belief(id, actor)
            .await?
            .and_then(|b| b.entrenchment))
    }

    /// Refuses a retract of belief `id` that `cap` does not allow: `id` is not found
    /// when `actor` cannot see it, and otherwise has [`cap_verdict`]'s answer.
    async fn check_retract_cap(
        &self,
        id: &MemId,
        actor: &ActorId,
        cap: Entrenchment,
    ) -> Result<()> {
        match self.read_old_belief(id, actor).await? {
            Some(belief) => cap_verdict(id, belief.entrenchment, cap),
            None => Err(not_visible("retract", "id", id)),
        }
    }

    /// Retracts belief `id` and then reads its blast radius. The stricter of `cap` and
    /// the write policy's tier cap, when either is set, bounds the tier it may retract.
    /// An `Err` means nothing was committed; a failed radius read after the commit is
    /// carried in the report.
    pub async fn retract_committed(
        &self,
        ctx: &RunContext,
        id: MemId,
        reason: Option<&str>,
        cap: Option<Entrenchment>,
    ) -> Result<RetractReport> {
        if let Some(cap) = WritePolicy::stricter_cap(cap, self.write_policy.tier_cap())
            && let Err(e) = self.check_retract_cap(&id, &ctx.actor, cap).await
        {
            warn!(
                op = "retract",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                id = %id,
                ok = false,
                error_kind = epistemic_error_kind(&e),
                "mem.write"
            );
            return Err(e);
        }
        let built = tql::retraction_ops(ctx, &id, reason);
        if let Err(e) = self.graph.write(&built.ops).await {
            let err = match RowCountMismatch::from_error(&e) {
                Some(m) if m.op >= built.link => {
                    self.explain_refusal(e, "retract", "id", &id, &ctx.actor, None)
                        .await
                }
                _ => e,
            };
            warn!(
                op = "retract",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                id = %id,
                ok = false,
                error_kind = epistemic_error_kind(&err),
                "mem.write"
            );
            return Err(err);
        }
        let (q, v, r) = tql::visible_blast_radius_read(&id, &ctx.actor, ctx.occurred_at);
        let radius = self
            .graph
            .read(&q, &v, &r)
            .await
            .map(|docs| {
                let mut radius = dedup_ids(&docs);
                radius.sort();
                radius.into_iter().map(MemId).collect()
            })
            .map_err(|e| {
                EpistemicError::Storage(format!(
                    "retract of {} committed; reading its blast radius failed: {e}",
                    id.0
                ))
            });
        let blast_radius = radius.as_ref().ok().map(|r: &Vec<MemId>| r.len() as u64);
        info!(
            op = "retract",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            id = %id,
            ok = true,
            blast_radius = blast_radius,
            radius_read_ok = radius.is_ok(),
            "mem.write"
        );
        Ok(RetractReport { radius })
    }

    /// The checks a belief assertion passes before any graph I/O: the write policy's
    /// method, the method's own tier ceiling, the write policy's tier cap, then the
    /// confidence, evidence and validity window. Returns the tier and window start to
    /// write.
    pub(super) fn precheck_assert(
        &self,
        ctx: &RunContext,
        draft: &BeliefDraft,
        evidence: &[MemId],
        method: DerivationMethod,
    ) -> Result<CheckedAssert> {
        self.write_policy.check_method(method)?;
        let entrenchment = draft
            .entrenchment
            .unwrap_or_else(|| Entrenchment::for_method(method));
        check_ceiling(method, entrenchment)?;
        self.check_tier(entrenchment)?;
        let confidence_method = if entrenchment == Entrenchment::Llm {
            DerivationMethod::LlmSynthesis
        } else {
            method
        };
        validate_confidence(draft.confidence, Some(confidence_method))?;
        validate_evidence(evidence, "derive")?;
        let valid_from = draft_valid_from(ctx, draft);
        validate_window(valid_from, draft.valid_to)?;
        Ok(CheckedAssert {
            entrenchment,
            valid_from,
            visibility: draft.visibility.unwrap_or(Visibility::Private),
        })
    }

    /// Refuses writing a belief at `tier` above the write policy's tier cap.
    fn check_tier(&self, tier: Entrenchment) -> Result<()> {
        match self.write_policy.tier_cap() {
            Some(cap) if tier.strength() > cap.strength() => {
                Err(EpistemicError::EntrenchmentViolation(format!(
                    "an agent cannot write a '{}' belief; its writes are at most '{}'",
                    tier.as_str(),
                    cap.as_str()
                )))
            }
            _ => Ok(()),
        }
    }

    /// Reads the tier and visibility of belief `old` when it is visible to `actor`;
    /// `None` when it is absent or not visible.
    async fn read_old_belief(&self, old: &MemId, actor: &ActorId) -> Result<Option<OldBelief>> {
        let (q, v, r) = tql::supersede_old_read(old, actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        let Some(d) = docs.first() else {
            return Ok(None);
        };
        Ok(Some(OldBelief {
            entrenchment: Entrenchment::from_str(&str_field(d, "e")),
            visibility: widest_visibility(&sub_strings(d, "vis", "v"))?,
        }))
    }

    /// The domain-edge relation labels of asserted belief `id`, read from the graph's
    /// relation instances while the belief is visible to `actor`.
    pub(crate) async fn domain_edge_relations(
        &self,
        id: &MemId,
        actor: &ActorId,
    ) -> Result<BTreeSet<String>> {
        Ok(self
            .relation_labels_of(id, actor)
            .await?
            .into_iter()
            .filter(|label| is_domain_relation(label))
            .collect())
    }

    /// The relation type labels asserted belief `id` plays a role in, one per row the
    /// graph returns, while the belief is visible to `actor`.
    async fn relation_labels_of(&self, id: &MemId, actor: &ActorId) -> Result<Vec<String>> {
        let (q, v, r) = tql::domain_edge_relations_read(id, actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        docs.iter().map(|d| required_str(d, "rt")).collect()
    }

    /// The relation type labels asserted belief `id` plays a role in, one per row the
    /// graph returns, for integration tests.
    #[doc(hidden)]
    pub async fn relation_labels_for_test(
        &self,
        id: &MemId,
        actor: &ActorId,
    ) -> Result<Vec<String>> {
        self.relation_labels_of(id, actor).await
    }

    /// The ops that write belief `id` at `entrenchment` and `visibility`: the belief
    /// with its run and actor stamps and its validity rows (`window`, or `None` for
    /// rows a correction inherits), its derivation from `evidence`, and, when retrieval
    /// provenance is on, its links to the run's retrievals whose candidates overlap
    /// that evidence.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct part of the belief"
    )]
    pub(super) fn belief_ops(
        &self,
        ctx: &RunContext,
        b: &BeliefDraft,
        id: &MemId,
        evidence: &[MemId],
        method: DerivationMethod,
        entrenchment: Entrenchment,
        visibility: Visibility,
        window: Option<Window>,
    ) -> BeliefOps {
        let mut ops = tql::insert_belief_ops(ctx, b, id, entrenchment, visibility, window);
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

/// The visibility of a successor drafted as `new` replacing `old`: the draft's, else
/// `old`'s. A team or shared belief is never given a private successor.
fn successor_visibility(new: &BeliefDraft, old: &OldBelief) -> Result<Visibility> {
    let visibility = new.visibility.unwrap_or(old.visibility);
    if old.visibility != Visibility::Private && visibility == Visibility::Private {
        return Err(EpistemicError::InvalidInput(format!(
            "cannot give a private successor to a {} belief; withdraw it with retract instead",
            old.visibility.as_str()
        )));
    }
    Ok(visibility)
}

/// What a supersede reads of the belief it replaces.
struct OldBelief {
    /// Its stored tier, when it has a readable one.
    entrenchment: Option<Entrenchment>,
    /// The widest visibility among its ownerships; private when none is stored.
    visibility: Visibility,
}

/// What [`MemWriter::precheck_assert`] settled for an assertion: the tier it is
/// written at and the start of its world-time window.
pub(super) struct CheckedAssert {
    pub(super) entrenchment: Entrenchment,
    pub(super) valid_from: DateTime,
    pub(super) visibility: Visibility,
}

/// The highest tier a belief derived by `method` may claim: a human assertion may
/// claim any tier, every other method its own.
fn assert_ceiling(method: DerivationMethod) -> Entrenchment {
    match method {
        DerivationMethod::HumanAssertion => Entrenchment::Axiom,
        other => Entrenchment::for_method(other),
    }
}

/// Refuses `tier` when it ranks above what a belief derived by `method` may claim.
fn check_ceiling(method: DerivationMethod, tier: Entrenchment) -> Result<()> {
    let ceiling = assert_ceiling(method);
    if tier.strength() > ceiling.strength() {
        return Err(EpistemicError::EntrenchmentViolation(format!(
            "a belief derived by '{}' may claim at most '{}', not '{}'",
            method.as_str(),
            ceiling.as_str(),
            tier.as_str()
        )));
    }
    Ok(())
}

/// The start of draft `b`'s world-time window: its `valid_from`, else the run's
/// `occurred_at`.
pub(super) fn draft_valid_from(ctx: &RunContext, b: &BeliefDraft) -> DateTime {
    b.valid_from.unwrap_or(ctx.occurred_at)
}

/// Refuses a world-time window `[vf, vt)` that is empty or inverted: when `vt` is
/// given it must be strictly after `vf`.
pub(crate) fn validate_window(vf: DateTime, vt: Option<DateTime>) -> Result<()> {
    refused(validation::window_refusal(vf, vt))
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

/// The parts of a belief write that name a failed op.
pub(super) struct WrittenBelief<'a> {
    /// The belief written.
    pub(super) id: &'a MemId,
    pub(super) evidence: &'a [MemId],
    /// The derivation op's index, when the belief has evidence.
    pub(super) derivation: Option<usize>,
    pub(super) provenance: &'a [ProvenanceOp],
    /// Its domain edges, when it was written with any.
    pub(super) edges: Option<WrittenEdges<'a>>,
}

impl MemWriter {
    /// `err`, or the refusal it stands for when op `at` failed on one of `inputs`, each
    /// a field and the ids it named. The ids are read back as the write matched them;
    /// the first input naming one that `actor` cannot see is blamed, with every such id
    /// in it. When all are there the write lost a race, and stays a storage error.
    /// `what` words the operation.
    async fn name_missing_ids(
        &self,
        err: EpistemicError,
        at: Option<usize>,
        what: &str,
        kind: tql::IdKind,
        inputs: &[(&'static str, &[MemId])],
        actor: &ActorId,
    ) -> EpistemicError {
        let Some(m) = RowCountMismatch::from_error(&err).filter(|m| Some(m.op) == at) else {
            return err;
        };
        let named: Vec<&MemId> = inputs.iter().flat_map(|(_, ids)| *ids).collect();
        let visible = match self.visible_ids(kind, &named, actor).await {
            Ok(visible) => visible,
            Err(reread) => return reread_failed(&err, what, reread),
        };
        let unmatched = |ids: &[&MemId]| {
            format!(
                "{what} matched {} row(s): no {} visible to the caller matches one of [{}]; \
                 nothing was committed",
                m.got,
                kind.noun(),
                backticked(ids.iter().map(|id| &id.0))
            )
        };
        for (field, ids) in inputs {
            let missing: Vec<&MemId> = ids.iter().filter(|id| !visible.contains(&id.0)).collect();
            if let Some(ids) = MissingIds::from_ids(missing.iter().copied().cloned().collect()) {
                return EpistemicError::NotFound {
                    field,
                    resource: kind.label(),
                    ids,
                    message: unmatched(&missing),
                };
            }
        }
        EpistemicError::Storage(format!("{}: {}", unmatched(&named), storage_words(&err)))
    }

    /// Which of `ids` name an item of `kind` visible to `actor`.
    async fn visible_ids(
        &self,
        kind: tql::IdKind,
        ids: &[&MemId],
        actor: &ActorId,
    ) -> Result<HashSet<String>> {
        let (q, v, rows) = tql::visible_ids_read(kind, ids, actor);
        let docs = self.graph.read_rows(&q, &v, &rows).await?;
        docs.iter().map(|d| required_str(d, "id")).collect()
    }

    /// `err`, reworded when it is a row-count mismatch on an op of the belief `written`:
    /// its derivation, a retrieval-provenance link, or a domain edge.
    pub(super) async fn explain_belief_write(
        &self,
        err: EpistemicError,
        actor: &ActorId,
        written: &WrittenBelief<'_>,
    ) -> EpistemicError {
        let err = self
            .name_missing_ids(
                err,
                written.derivation,
                &format!("derivation of {}", written.id.0),
                tql::IdKind::MemoryItem,
                &[("evidence", written.evidence)],
                actor,
            )
            .await;
        let err = name_missing_provenance(err, written.provenance, written.id);
        match &written.edges {
            Some(edges) => name_failing_edge(err, edges),
            None => err,
        }
    }
}

#[async_trait]
impl EpistemicWriter for MemWriter {
    async fn observe(&self, ctx: &RunContext, ep: EpisodeDraft) -> Result<MemId> {
        let id = mint("mem/ep");
        // AUTHORITATIVE: commit the episode (both times + run/actor stamp). Only
        // beliefs are recallable through the index, so an episode is not indexed.
        if let Err(e) = self.graph.write(&tql::observe_ops(ctx, &ep, &id)).await {
            warn!(
                op = "remember",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                ok = false,
                error_kind = epistemic_error_kind(&e),
                "mem.write"
            );
            return Err(e);
        }
        info!(
            op = "remember",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            id = %id,
            ok = true,
            "mem.write"
        );
        Ok(id)
    }

    async fn assert_belief(
        &self,
        ctx: &RunContext,
        b: BeliefDraft,
        evidence: &[MemId],
        method: DerivationMethod,
    ) -> Result<MemId> {
        let checked = match self.precheck_assert(ctx, &b, evidence, method) {
            Ok(checked) => checked,
            Err(e) => {
                warn!(
                    op = "derive",
                    run_id = %ctx.run_id,
                    actor = %ctx.actor,
                    method = method.as_str(),
                    evidence_count = evidence.len() as u64,
                    ok = false,
                    error_kind = epistemic_error_kind(&e),
                    "mem.write"
                );
                return Err(e);
            }
        };
        let id = mint("mem/bel");
        // AUTHORITATIVE: belief + provenance stamp + (evidence⇒derivation) commit first.
        let BeliefOps {
            mut ops,
            derivation,
            provenance,
        } = self.belief_ops(
            ctx,
            &b,
            &id,
            evidence,
            method,
            checked.entrenchment,
            checked.visibility,
            Some((checked.valid_from, b.valid_to)),
        );
        let used_retrievals = provenance.iter().filter(|p| p.item.is_none()).count() as u64;
        let embed_started = Instant::now();
        let embed_ops = self.belief_embedding_ops(&id, &b.text, b.valid_to).await;
        let embed_ms = embed_started.elapsed().as_millis() as u64;
        let embedded = !embed_ops.is_empty();
        ops.extend(embed_ops);
        if let Err(e) = self.graph.write(&ops).await {
            let written = WrittenBelief {
                id: &id,
                evidence,
                derivation,
                provenance: &provenance,
                edges: None,
            };
            let e = self.explain_belief_write(e, &ctx.actor, &written).await;
            warn!(
                op = "derive",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                method = method.as_str(),
                entrenchment = checked.entrenchment.as_str(),
                visibility = checked.visibility.as_str(),
                evidence_count = evidence.len() as u64,
                embed_ms = embed_ms,
                embedded = embedded,
                ok = false,
                error_kind = epistemic_error_kind(&e),
                "mem.write"
            );
            return Err(e);
        }
        info!(
            op = "derive",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            id = %id,
            method = method.as_str(),
            entrenchment = checked.entrenchment.as_str(),
            visibility = checked.visibility.as_str(),
            evidence_count = evidence.len() as u64,
            used_retrievals = used_retrievals,
            embed_ms = embed_ms,
            embedded = embedded,
            ok = true,
            "mem.write"
        );
        Ok(id)
    }

    async fn supersede_with(
        &self,
        ctx: &RunContext,
        old: MemId,
        new: BeliefDraft,
        reason: &str,
        mode: SupersedeMode,
        method: Option<DerivationMethod>,
        carry: Carry,
    ) -> Result<Superseded> {
        let plan = match self
            .plan_supersede(ctx, &old, new, mode, method, carry)
            .await
        {
            Ok(plan) => plan,
            Err(e) => {
                warn!(
                    op = "supersede",
                    run_id = %ctx.run_id,
                    actor = %ctx.actor,
                    old_id = %old,
                    requested_mode = mode.as_str(),
                    ok = false,
                    error_kind = epistemic_error_kind(&e),
                    "mem.write"
                );
                return Err(e);
            }
        };
        // A plain supersede would drop every domain edge `old` carries. A belief no longer
        // current reads no edge and gets its usual refusal at the link op.
        let edged = self.domain_edge_relations(&old, &ctx.actor).await?;
        if !edged.is_empty() {
            let err = domain_edge_refusal(&old, &edged);
            warn!(
                op = "supersede",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                old_id = %old,
                requested_mode = mode.as_str(),
                ok = false,
                error_kind = epistemic_error_kind(&err),
                "mem.write"
            );
            return Err(err);
        }
        let new_id = mint("mem/bel");
        let ops = tql::insert_belief_ops(
            ctx,
            &plan.new,
            &new_id,
            plan.entrenchment,
            plan.visibility,
            plan.new_rows,
        );
        let written = WrittenBelief {
            id: &new_id,
            evidence: &[],
            derivation: None,
            provenance: &[],
            edges: None,
        };
        self.commit_supersede(ctx, &old, &plan, &written, ops, reason, carry)
            .await
    }

    async fn retract(
        &self,
        ctx: &RunContext,
        id: MemId,
        reason: Option<&str>,
    ) -> Result<Vec<MemId>> {
        self.retract_committed(ctx, id, reason, None).await?.radius
    }

    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<AnomalyId> {
        if let Err(e) = refused(validation::contest_refusal(claims)) {
            warn!(
                op = "contest",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                claims_count = claims.len() as u64,
                ok = false,
                error_kind = epistemic_error_kind(&e),
                "mem.write"
            );
            return Err(e);
        }
        let anomaly = mint("mem/anom");
        let built = tql::contest_ops(ctx, &anomaly, claims);
        if let Err(e) = self.graph.write(&built.ops).await {
            let err = self
                .name_missing_ids(
                    e,
                    Some(built.link),
                    "contest",
                    tql::IdKind::Belief,
                    &[("claims", claims)],
                    &ctx.actor,
                )
                .await;
            warn!(
                op = "contest",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                claims_count = claims.len() as u64,
                ok = false,
                error_kind = epistemic_error_kind(&err),
                "mem.write"
            );
            return Err(err);
        }
        info!(
            op = "contest",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            id = %anomaly,
            claims_count = claims.len() as u64,
            ok = true,
            "mem.write"
        );
        Ok(AnomalyId(anomaly.0))
    }

    async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: MemId,
        assumptions: &[MemId],
    ) -> Result<()> {
        if let Err(e) = refused(validation::rests_on_refusal(&resting, assumptions)) {
            warn!(
                op = "rests_on",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                resting = %resting,
                assumptions_count = assumptions.len() as u64,
                ok = false,
                error_kind = epistemic_error_kind(&e),
                "mem.write"
            );
            return Err(e);
        }
        let built = tql::rests_on_ops(ctx, &resting, assumptions);
        if let Err(e) = self.graph.write(&built.ops).await {
            let err = self
                .name_missing_ids(
                    e,
                    Some(built.link),
                    "rests_on",
                    tql::IdKind::MemoryItem,
                    &[
                        ("resting", std::slice::from_ref(&resting)),
                        ("assumptions", assumptions),
                    ],
                    &ctx.actor,
                )
                .await;
            warn!(
                op = "rests_on",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                resting = %resting,
                assumptions_count = assumptions.len() as u64,
                ok = false,
                error_kind = epistemic_error_kind(&err),
                "mem.write"
            );
            return Err(err);
        }
        info!(
            op = "rests_on",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            resting = %resting,
            assumptions_count = assumptions.len() as u64,
            ok = true,
            "mem.write"
        );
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
        let built = tql::resolve_prediction_ops(ctx, &b, &ep_id, oc);
        let link = built.link;
        self.graph
            .write(&built.ops)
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
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    /// The belief is missing or not visible to the caller.
    Absent,
    /// The belief is visible and no longer current.
    Ended(EndedState),
    /// A currently believed row of the belief was recorded after the write's stamp.
    ClockSkew,
    /// A world change's effective time `eff`, set by the input `field`, lies outside
    /// every current row of the belief.
    Window { eff: DateTime, field: &'static str },
    /// The belief's current rows changed between the supersede's read of them and its
    /// write, so the resolution written no longer matches them.
    ConcurrentChange,
}

/// A belief-validity row's world window: its `valid-from` and optional `valid-to`.
type Window = (DateTime, Option<DateTime>);

/// The currently believed rows a world change at `eff` leaves on the old belief, given
/// its currently believed `rows`: each row that starts before `eff`, ending at `eff`
/// when it ended later or never. Every other row is closed.
pub(super) fn world_change_kept_rows(rows: &[Window], eff: DateTime) -> Vec<Window> {
    rows.iter()
        .filter(|&&(vf, _)| vf < eff)
        .map(|&(vf, vt)| (vf, Some(vt.map_or(eff, |vt| vt.min(eff)))))
        .collect()
}

/// A requested world change at `eff`, resolved from the rows it keeps: a world change
/// when it keeps any, else a correction that closes every row.
fn resolve_world_change(kept: &[Window], eff: DateTime) -> tql::SupersedeResolution {
    if kept.is_empty() {
        tql::SupersedeResolution::DowngradedCorrection { eff }
    } else {
        tql::SupersedeResolution::WorldChange { eff }
    }
}

/// The longest supersession lineage a refusal walks to name a successor.
const MAX_LINEAGE_WALK: usize = 64;

/// What a supersede settled before its write: the successor's draft, tier,
/// visibility and window, and how the old belief's rows resolve.
pub(super) struct PlannedSupersede {
    /// The successor's draft, with the method's tier filled in when it named none.
    pub(super) new: BeliefDraft,
    /// The successor's own window, or `None` when it inherits old's rows.
    pub(super) new_rows: Option<Window>,
    /// The successor's tier.
    pub(super) entrenchment: Entrenchment,
    /// The successor's visibility.
    pub(super) visibility: Visibility,
    /// How the old belief's rows resolve.
    pub(super) res: tql::SupersedeResolution,
}

impl MemWriter {
    /// Every check a supersede of `old` by `new` makes before its write: the method's
    /// policy and ceiling, `carry` against `mode`, the confidence, the window, the tier cap,
    /// that the caller can see `old`, invariant 7 and the successor's visibility; then the
    /// resolution of old's rows under `mode`.
    pub(super) async fn plan_supersede(
        &self,
        ctx: &RunContext,
        old: &MemId,
        new: BeliefDraft,
        mode: SupersedeMode,
        method: Option<DerivationMethod>,
        carry: Carry,
    ) -> Result<PlannedSupersede> {
        // A named method is checked against the write policy, gives a draft with no
        // tier the method's tier, and caps an explicit tier at the method's ceiling,
        // as an assertion's method does.
        let mut new = new;
        if let Some(method) = method {
            self.write_policy.check_method(method)?;
            let tier = *new
                .entrenchment
                .get_or_insert_with(|| Entrenchment::for_method(method));
            check_ceiling(method, tier)?;
        }
        refused(validation::same_claim_refusal(carry.same_claim, mode))?;
        validate_confidence(new.confidence, None)?;
        // The new belief's window: a world change starts it at `eff`; a correction
        // takes the draft's bounds, or inherits old's rows when the draft gives none.
        let explicit = new.valid_from.is_some() || new.valid_to.is_some();
        let new_rows = match mode {
            SupersedeMode::Correction if !explicit => None,
            _ => {
                let vf = draft_valid_from(ctx, &new);
                validate_window(vf, new.valid_to)?;
                Some((vf, new.valid_to))
            }
        };
        // Invariant 7 entrenchment guard: a lower-entrenchment belief is STRUCTURALLY
        // forbidden from superseding a higher-entrenchment one. Read the OLD belief's
        // entrenchment; the NEW belief's entrenchment is its explicit tier when the
        // draft carries one, else it INHERITS the old belief's tier (a revision
        // preserves entrenchment) — falling back to "inferred" only when the old belief
        // has no readable tier. Reject (writing NOTHING) when the new tier ranks below
        // the old.
        // Under a tier cap the new belief never inherits: its tier is resolved here, to
        // its explicit tier or `llm`, and checked before anything is read.
        let capped_tier = self
            .write_policy
            .tier_cap()
            .map(|_| new.entrenchment.unwrap_or(Entrenchment::Llm));
        if let Some(tier) = capped_tier {
            self.check_tier(tier)?;
        }
        // `None` inherits the old tier as stored, which can never rank below it.
        let new_tier = capped_tier.or(new.entrenchment);
        let check_llm_confidence =
            || validate_confidence(new.confidence, Some(DerivationMethod::LlmSynthesis));
        if new_tier == Some(Entrenchment::Llm) {
            check_llm_confidence()?;
        }
        let Some(old_belief) = self.read_old_belief(old, &ctx.actor).await? else {
            return Err(not_visible("supersede", "old", old));
        };
        let old_tier = old_belief.entrenchment;
        if capped_tier.is_some() && old_tier.is_none() {
            return Err(EpistemicError::EntrenchmentViolation(format!(
                "cannot supersede {}: its entrenchment is not readable as this actor",
                old.0
            )));
        }
        let entrenchment = new_tier.or(old_tier).unwrap_or(Entrenchment::Inferred);
        // A named tier's confidence was checked before the read.
        if new_tier.is_none() && entrenchment == Entrenchment::Llm {
            check_llm_confidence()?;
        }
        // An unknown or absent old tier ranks least, so it never blocks a supersede.
        if let (Some(tier), Some(old_ent)) = (new_tier, old_tier)
            && tier.strength() < old_ent.strength()
        {
            return Err(EpistemicError::EntrenchmentViolation(format!(
                "a '{}' belief cannot supersede a more-entrenched \
                     '{}' belief (invariant 7)",
                entrenchment.as_str(),
                old_ent.as_str()
            )));
        }
        // Checked after invariant 7, so an agent barred by it is told so first.
        let visibility = successor_visibility(&new, &old_belief)?;
        // A world change at `eff` keeps old's rows that start before `eff`, truncated
        // at `eff`; when none does, it closes every row, which is a correction. The
        // resolution is read from old's rows here and proved again by the link op, so
        // a concurrent change to those rows rolls the write back.
        let res = match mode {
            SupersedeMode::WorldChange => {
                let eff = draft_valid_from(ctx, &new);
                let kept = world_change_kept_rows(&self.current_rows(old, &ctx.actor).await?, eff);
                resolve_world_change(&kept, eff)
            }
            SupersedeMode::Correction => tql::SupersedeResolution::Correction {
                inherit: !explicit,
                same_claim: carry.same_claim,
            },
        };
        Ok(PlannedSupersede {
            new,
            new_rows,
            entrenchment,
            visibility,
            res,
        })
    }

    /// Writes `ops`, which write the successor `written`, together with the supersession
    /// of `old` that `plan` resolved and what `carry` copies from it. A refusal at the link
    /// op is worded by re-reading `old`; any other write error is explained as the
    /// successor's ([`Self::explain_belief_write`]).
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct part of the write"
    )]
    pub(super) async fn commit_supersede(
        &self,
        ctx: &RunContext,
        old: &MemId,
        plan: &PlannedSupersede,
        written: &WrittenBelief<'_>,
        ops: Vec<GraphWrite>,
        reason: &str,
        carry: Carry,
    ) -> Result<Superseded> {
        let PlannedSupersede {
            new, new_rows, res, ..
        } = plan;
        let (new_rows, res) = (*new_rows, *res);
        let new_id = written.id;
        // AUTHORITATIVE: new belief + supersession lineage + old→superseded + old's
        // intervals and embedding resolution commit together.
        let mut ops = ops;
        // The successor's embedding precedes the supersession ops, so a refusal at
        // the link op is still found at its own index.
        let embed_started = Instant::now();
        let embed_ops = self
            .belief_embedding_ops(new_id, &new.text, new_rows.and_then(|(_, vt)| vt))
            .await;
        let embed_ms = embed_started.elapsed().as_millis() as u64;
        let embedded = !embed_ops.is_empty();
        ops.extend(embed_ops);
        let first_supersession = ops.len();
        ops.extend(tql::supersession_ops(&ctx.actor, old, new_id, reason, res));
        if carry.assumptions {
            ops.push(tql::carry_assumptions_op(ctx, old, new_id));
        }
        if let Err(e) = self.graph.write(&ops).await {
            let err = match RowCountMismatch::from_error(&e) {
                Some(m) if m.op >= first_supersession + tql::SUPERSESSION_LINK_OP => {
                    let time = match new.valid_from {
                        Some(_) => "valid_from",
                        None => "mode",
                    };
                    self.explain_refusal(e, "supersede", "old", old, &ctx.actor, Some((res, time)))
                        .await
                }
                _ => self.explain_belief_write(e, &ctx.actor, written).await,
            };
            warn!(
                op = "supersede",
                run_id = %ctx.run_id,
                actor = %ctx.actor,
                old_id = %old,
                entrenchment = plan.entrenchment.as_str(),
                visibility = plan.visibility.as_str(),
                mode = res.applied_mode().as_str(),
                embed_ms = embed_ms,
                embedded = embedded,
                ok = false,
                error_kind = epistemic_error_kind(&err),
                "mem.write"
            );
            return Err(err);
        }
        info!(
            op = "supersede",
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            old_id = %old,
            new_id = %new_id,
            entrenchment = plan.entrenchment.as_str(),
            visibility = plan.visibility.as_str(),
            mode = res.applied_mode().as_str(),
            embed_ms = embed_ms,
            embedded = embedded,
            ok = true,
            "mem.write"
        );
        Ok(Superseded {
            id: new_id.clone(),
            mode: res.applied_mode(),
        })
    }

    /// The `(valid-from, valid-to)` of each currently believed row of belief `id`,
    /// when `id` is visible to `actor`.
    async fn current_rows(&self, id: &MemId, actor: &ActorId) -> Result<Vec<Window>> {
        let (q, v, r) = tql::current_rows_read(id, actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        docs.iter()
            .map(|d| {
                let bad = || {
                    EpistemicError::Storage(format!(
                        "a currently believed row of {} has no valid window: {d}",
                        id.0
                    ))
                };
                let vf = dt_field(d, "vf").ok_or_else(bad)?;
                let vt = match d.get("vt") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(_) => Some(dt_field(d, "vt").ok_or_else(bad)?),
                };
                Ok((vf, vt))
            })
            .collect()
    }

    /// The `(valid-from, valid-to)` of each currently believed row of belief `id`
    /// visible to `actor`, one per row, for integration tests.
    #[doc(hidden)]
    pub async fn current_rows_for_test(&self, id: &MemId, actor: &ActorId) -> Result<Vec<Window>> {
        self.current_rows(id, actor).await
    }

    /// The latest visible successor of belief `id`: the last belief reached by
    /// following its successors while each step is visible to `actor`. It may itself
    /// be superseded by a belief `actor` cannot see, or retracted. `None` when `id`
    /// has no successor visible to `actor`.
    async fn latest_visible_successor(&self, id: &MemId, actor: &ActorId) -> Result<Option<MemId>> {
        let mut latest = None;
        let mut at = id.clone();
        for _ in 0..MAX_LINEAGE_WALK {
            let (q, v, r) = tql::visible_successor_read(&at, actor);
            let docs = self.graph.read(&q, &v, &r).await?;
            let Some(next) = docs.first() else {
                break;
            };
            at = MemId(required_str(next, "id")?);
            latest = Some(at.clone());
        }
        Ok(latest)
    }

    /// The error for a `verb` of belief `id`, named by the input `field`, refused with
    /// `err` at its link op.
    async fn explain_refusal(
        &self,
        err: EpistemicError,
        verb: &str,
        field: &'static str,
        id: &MemId,
        actor: &ActorId,
        written: Option<(tql::SupersedeResolution, &'static str)>,
    ) -> EpistemicError {
        match self.refusal_reason(id, actor, written).await {
            Ok(why) => refusal(&err, verb, field, id, why),
            Err(reread) => reread_failed(&err, &format!("{verb} of `{}`", id.0), reread),
        }
    }

    /// Re-reads belief `id` after its link op matched no row and says why, in this
    /// order: `actor` cannot see it; it ended, with its latest visible successor when it
    /// was superseded; then, for a supersede `written` as a requested world change at a
    /// time set by the input beside it, a time the belief does not hold at, then current
    /// rows that now resolve differently from `written`; otherwise clock skew, the one
    /// condition left.
    async fn refusal_reason(
        &self,
        id: &MemId,
        actor: &ActorId,
        written: Option<(tql::SupersedeResolution, &'static str)>,
    ) -> Result<Refusal> {
        let (q, v, r) = tql::visible_belief_state_read(id, actor);
        let docs = self.graph.read(&q, &v, &r).await?;
        let Some(doc) = docs.first() else {
            return Ok(Refusal::Absent);
        };
        match state_of(doc, "state")? {
            BeliefState::Asserted => {}
            BeliefState::Retracted => return Ok(Refusal::Ended(EndedState::Retracted)),
            BeliefState::Superseded => {
                let successor = self.latest_visible_successor(id, actor).await?;
                return Ok(Refusal::Ended(EndedState::Superseded { successor }));
            }
        }
        if let Some((written, field)) = written
            && let Some(eff) = written.requested_eff()
        {
            let (q, v, r) = tql::holds_at_read(id, eff);
            if self.graph.read(&q, &v, &r).await?.is_empty() {
                return Ok(Refusal::Window { eff, field });
            }
            let kept = world_change_kept_rows(&self.current_rows(id, actor).await?, eff);
            if resolve_world_change(&kept, eff) != written {
                return Ok(Refusal::ConcurrentChange);
            }
        }
        Ok(Refusal::ClockSkew)
    }
}

/// The refusal of a plain supersede of `old`, which carries the domain edges
/// `relations`.
fn domain_edge_refusal(old: &MemId, relations: &BTreeSet<String>) -> EpistemicError {
    EpistemicError::InvalidInput(format!(
        "cannot supersede {}: it carries domain edge(s) {}, which supersede would drop; \
         revise it through the operation of the extension that owns the edge, or retract it",
        old.0,
        backticked(relations)
    ))
}

/// `names` in backticks, comma-separated, in iteration order.
pub(super) fn backticked<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    names
        .into_iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The message of a storage error without its kind, to end another storage error with.
fn storage_words(err: &EpistemicError) -> &str {
    match err {
        EpistemicError::Storage(msg) => msg,
        _ => "",
    }
}

/// The refusal of a `verb` of belief `id`, named by the input `field`, which its caller
/// cannot see. A hidden belief and a missing one are told alike.
fn not_visible(verb: &str, field: &'static str, id: &MemId) -> EpistemicError {
    EpistemicError::NotFound {
        field,
        resource: tql::IdKind::Belief.label(),
        ids: MissingIds::one(id.clone()),
        message: format!(
            "{verb} of `{}`: not a current belief visible to the caller; nothing was committed",
            id.0
        ),
    }
}

/// The error for a `verb` of belief `id`, named by the input `field`, refused with `err`
/// at its link op because of `why`: the caller's to fix when the belief cannot be acted
/// on as asked, and a storage error when the write met another or an earlier clock.
fn refusal(
    err: &EpistemicError,
    verb: &str,
    field: &'static str,
    id: &MemId,
    why: Refusal,
) -> EpistemicError {
    let worded = |reason: String| format!("{verb} of `{}`: {reason}; nothing was committed", id.0);
    let raced = |reason: String| {
        EpistemicError::Storage(format!("{}: {}", worded(reason), storage_words(err)))
    };
    match why {
        Refusal::Absent => not_visible(verb, field, id),
        Refusal::Ended(state) => {
            let reason = match &state {
                EndedState::Retracted => "it was retracted".to_string(),
                EndedState::Superseded { successor: None } => "it was superseded".to_string(),
                EndedState::Superseded {
                    successor: Some(successor),
                } => format!(
                    "it was superseded, and its latest visible successor is {}",
                    successor.0
                ),
            };
            EpistemicError::Refused {
                field,
                message: worded(reason),
                ended: Some(EndedBelief {
                    id: id.clone(),
                    state,
                    edge: None,
                }),
            }
        }
        Refusal::Window { eff, field } => EpistemicError::Refused {
            field,
            message: worded(format!(
                "{} does not hold at the effective time {}; use mode correction",
                id.0,
                eff.to_rfc3339()
            )),
            ended: None,
        },
        Refusal::ClockSkew => raced(format!(
            "a currently believed interval of {} was recorded after this write's clock (clock skew)",
            id.0
        )),
        Refusal::ConcurrentChange => raced(format!(
            "{} changed while this supersede was written; retry",
            id.0
        )),
    }
}

/// The error for `what`, refused with `err`, when re-reading why failed with `reread`: a
/// lost server or a schema mismatch as it is, since it is the cause to act on, and
/// anything else as a storage error carrying both.
fn reread_failed(err: &EpistemicError, what: &str, reread: EpistemicError) -> EpistemicError {
    match reread {
        EpistemicError::Unreachable(_) | EpistemicError::SchemaMismatch { .. } => reread,
        _ => EpistemicError::Storage(format!(
            "{what}: refused, and reading why failed ({reread}); nothing was committed: {err}"
        )),
    }
}

/// Refuses an evidence list that names one id more than once, worded for `verb`.
pub(super) fn validate_evidence(evidence: &[MemId], verb: &str) -> Result<()> {
    refused(validation::duplicate_refusal(evidence, verb, "evidence"))
}

/// Rejects a confidence that is not a number in `[0.0, 1.0]`, and a confidence of
/// 1.0 from a probabilistic derivation method (invariant 7).
pub(super) fn validate_confidence(
    confidence: Option<f64>,
    method: Option<DerivationMethod>,
) -> Result<()> {
    refused(validation::confidence_refusal(confidence, method))
}

/// A refusal's words as an `InvalidInput`; no refusal is `Ok`.
fn refused(refusal: Option<String>) -> Result<()> {
    refusal.map_or(Ok(()), |m| Err(EpistemicError::InvalidInput(m)))
}

/// The retract cap's verdict on belief `id`, which the actor sees at `tier`: within `cap`
/// is allowed; above it, or with no readable tier, is an invariant-7 refusal.
pub(super) fn cap_verdict(id: &MemId, tier: Option<Entrenchment>, cap: Entrenchment) -> Result<()> {
    match tier {
        None => Err(EpistemicError::EntrenchmentViolation(format!(
            "cannot retract {}: its entrenchment is not readable as this actor",
            id.0
        ))),
        Some(tier) if tier.strength() > cap.strength() => {
            Err(EpistemicError::EntrenchmentViolation(format!(
                "cannot retract {}: it is '{}', above '{}'",
                id.0,
                tier.as_str(),
                cap.as_str()
            )))
        }
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use chrono::TimeZone;
    use proptest::prelude::*;

    fn at(minutes: i64) -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
            + chrono::Duration::minutes(minutes)
    }

    /// Up to six non-overlapping windows in time order, the last possibly open, and a
    /// world-change time that may fall before, inside, between or after them, or on a
    /// boundary.
    fn rows_and_eff() -> impl Strategy<Value = (Vec<Window>, DateTime)> {
        (
            proptest::collection::btree_set(0i64..10_000, 0..=12),
            any::<bool>(),
            -10i64..10_010,
            proptest::option::of(any::<prop::sample::Index>()),
        )
            .prop_map(|(points, open_last, eff, on_boundary)| {
                let points: Vec<i64> = points.into_iter().collect();
                // Half the time `eff` lands exactly on a row's start or end.
                let eff = match on_boundary {
                    Some(i) if !points.is_empty() => points[i.index(points.len())],
                    _ => eff,
                };
                let mut rows: Vec<Window> = points
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&[from, to]| (at(from), Some(at(to))))
                    .collect();
                if open_last && let Some(last) = rows.last_mut() {
                    last.1 = None;
                }
                (rows, at(eff))
            })
    }

    fn overlap(a: &Window, b: &Window) -> bool {
        let ends_after = |end: Option<DateTime>, start: DateTime| end.is_none_or(|e| e > start);
        ends_after(a.1, b.0) && ends_after(b.1, a.0)
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn kept_rows_end_at_or_before_eff((rows, eff) in rows_and_eff()) {
            for (vf, vt) in world_change_kept_rows(&rows, eff) {
                let vt = vt.expect("a kept row always ends");
                prop_assert!(vf < eff && vf < vt && vt <= eff, "{vf} {vt} {eff}");
            }
        }

        #[test]
        fn kept_rows_are_exactly_those_starting_before_eff((rows, eff) in rows_and_eff()) {
            let want: Vec<Window> = rows
                .iter()
                .filter(|(vf, _)| *vf < eff)
                .map(|&(vf, vt)| (vf, Some(match vt {
                    Some(vt) if vt < eff => vt,
                    _ => eff,
                })))
                .collect();
            prop_assert_eq!(world_change_kept_rows(&rows, eff), want);
        }

        #[test]
        fn kept_rows_stay_non_overlapping((rows, eff) in rows_and_eff()) {
            let kept = world_change_kept_rows(&rows, eff);
            for (i, a) in kept.iter().enumerate() {
                for b in &kept[i + 1..] {
                    prop_assert!(!overlap(a, b), "{a:?} {b:?}");
                }
            }
        }

        #[test]
        fn resolution_is_world_change_iff_anything_is_kept((rows, eff) in rows_and_eff()) {
            let kept = world_change_kept_rows(&rows, eff);
            let res = resolve_world_change(&kept, eff);
            let starts_before = rows.iter().any(|(vf, _)| *vf < eff);
            prop_assert_eq!(
                res,
                if starts_before {
                    tql::SupersedeResolution::WorldChange { eff }
                } else {
                    tql::SupersedeResolution::DowngradedCorrection { eff }
                }
            );
        }
    }

    /// The link op stores the applied mode, and an effective time only for a world
    /// change; a downgraded correction binds the requested time but never stores it.
    #[test]
    fn supersession_ops_store_the_applied_mode() {
        let eff = at(30);
        for res in [
            tql::SupersedeResolution::WorldChange { eff },
            tql::SupersedeResolution::DowngradedCorrection { eff },
            tql::SupersedeResolution::Correction {
                inherit: true,
                same_claim: false,
            },
            tql::SupersedeResolution::Correction {
                inherit: false,
                same_claim: false,
            },
        ] {
            let ops = tql::supersession_ops(
                &ActorId::new("a"),
                &MemId::new("mem/bel/old"),
                &MemId::new("mem/bel/new"),
                "why",
                res,
            );
            let link = &ops[tql::SUPERSESSION_LINK_OP].query;
            let mode = match res.applied_mode() {
                SupersedeMode::WorldChange => "world-change",
                SupersedeMode::Correction => "correction",
            };
            assert!(
                link.contains(&format!("has supersession-mode \"{mode}\"")),
                "{res:?}: {link}"
            );
            assert_eq!(
                link.contains("has effective-at"),
                matches!(res, tql::SupersedeResolution::WorldChange { .. }),
                "{res:?}: {link}"
            );
        }
    }
}
