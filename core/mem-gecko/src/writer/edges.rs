//! The per-extension [`BeliefEdgeWriter`]: validates a request against the bound
//! extension's declarations, confirms each relation against the live schema once, and
//! writes the belief with its edges in one transaction (design §1a, §4), or supersedes
//! a belief with its successor's edges in one.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use gecko_extension_api::{
    BeliefDraft, BeliefEdge, BeliefEdgeDecl, BeliefEdgeWriter, Carry, DerivationMethod,
    EpistemicError, GraphValue, MemId, RowCountMismatch, RunContext, SupersedeMode, Superseded,
};

use super::beliefs::{BeliefOps, WrittenBelief, backticked, validate_evidence};
use super::{MemWriter, Result, mint};
use crate::belief_edge::BeliefEdgeRegistry;
use crate::tql;

/// A [`BeliefEdgeWriter`] bound to one extension, named by the host.
pub(super) struct BoundEdgeWriter {
    writer: Arc<MemWriter>,
    extension: String,
}

impl BoundEdgeWriter {
    pub(super) fn new(writer: Arc<MemWriter>, extension: &str) -> Self {
        Self {
            writer,
            extension: extension.to_owned(),
        }
    }

    /// Confirms `decl` against the database schema, unless an earlier call already
    /// did. Only a pass is remembered. A schema without the declared relation, role,
    /// player or key is a schema mismatch; any other failed read keeps its class.
    async fn live_check(&self, decl: &BeliefEdgeDecl) -> Result<()> {
        let rel = decl.relation;
        let checked = |w: &MemWriter| {
            w.checked_relations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(rel)
        };
        // Concurrent first writes may both run the check; the only cost is duplicate reads.
        if checked(&self.writer) {
            return Ok(());
        }
        for check in tql::belief_edge_schema_reads(decl) {
            let (q, v, r) = &check.read;
            if self.writer.graph.read(q, v, r).await?.is_empty() {
                // The condition names the types involved; no one label is missing.
                return Err(EpistemicError::SchemaMismatch {
                    label: None,
                    message: format!("belief edge `{rel}` needs {}", check.condition),
                });
            }
        }
        self.writer
            .checked_relations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rel.to_owned());
        Ok(())
    }

    /// Confirms each distinct relation among `decls` against the live schema.
    async fn live_check_each(&self, decls: &[&BeliefEdgeDecl]) -> Result<()> {
        let mut seen = HashSet::new();
        for decl in decls {
            if seen.insert(decl.relation) {
                self.live_check(decl).await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BeliefEdgeWriter for BoundEdgeWriter {
    async fn assert_belief_with_edges(
        &self,
        ctx: &RunContext,
        draft: BeliefDraft,
        evidence: &[MemId],
        method: DerivationMethod,
        edges: &[BeliefEdge],
    ) -> Result<MemId> {
        let decls = edges
            .iter()
            .map(|e| validate_edge(&self.writer.belief_edges, &self.extension, e))
            .collect::<Result<Vec<_>>>()?;
        let checked = self.writer.precheck_assert(ctx, &draft, evidence, method)?;

        self.live_check_each(&decls).await?;

        let id = mint("mem/bel");
        let BeliefOps {
            mut ops,
            derivation,
            provenance,
        } = self.writer.belief_ops(
            ctx,
            &draft,
            &id,
            evidence,
            method,
            checked.entrenchment,
            checked.visibility,
            Some((checked.valid_from, draft.valid_to)),
        );
        let first_edge = ops.len();
        ops.extend(
            decls
                .iter()
                .zip(edges)
                .map(|(decl, edge)| tql::belief_edge_op(decl, &id, edge)),
        );
        ops.extend(
            self.writer
                .belief_embedding_ops(&id, &draft.text, draft.valid_to)
                .await,
        );
        // AUTHORITATIVE: the belief and every edge commit together or not at all.
        if let Err(e) = self.writer.graph.write(&ops).await {
            let written = WrittenBelief {
                id: &id,
                evidence,
                derivation,
                provenance: &provenance,
                edges: Some(WrittenEdges {
                    first: first_edge,
                    decls: &decls,
                    edges,
                }),
            };
            return Err(self
                .writer
                .explain_belief_write(e, &ctx.actor, &written)
                .await);
        }
        Ok(id)
    }

    async fn supersede_belief_with_edges(
        &self,
        ctx: &RunContext,
        old: MemId,
        draft: BeliefDraft,
        reason: &str,
        mode: SupersedeMode,
        method: DerivationMethod,
        evidence: &[MemId],
        edges: &[BeliefEdge],
        dropped: &[&str],
        carry: Carry,
    ) -> Result<Superseded> {
        let registry = &self.writer.belief_edges;
        let decls = edges
            .iter()
            .map(|e| validate_edge(registry, &self.extension, e))
            .collect::<Result<Vec<_>>>()?;
        validate_dropped(registry, &self.extension, dropped, edges)?;
        validate_evidence(evidence, "supersede")?;
        let plan = self
            .writer
            .plan_supersede(ctx, &old, draft, mode, Some(method), carry)
            .await?;

        // Every domain edge `old` carries is either written again or named as dropped.
        // A belief the caller cannot see reads no edge, so it gets the usual refusal.
        let uncovered = self
            .writer
            .domain_edge_relations(&old, &ctx.actor)
            .await?
            .into_iter()
            .filter(|rel| {
                !edges.iter().any(|e| &e.relation == rel) && !dropped.contains(&rel.as_str())
            })
            .collect::<Vec<_>>();
        if !uncovered.is_empty() {
            return Err(EpistemicError::InvalidInput(format!(
                "cannot supersede {}: it carries domain edge(s) {} that are neither supplied \
                 as edges nor named in dropped; supply each again or name it in dropped",
                old.0,
                backticked(&uncovered)
            )));
        }
        self.live_check_each(&decls).await?;

        let new_id = mint("mem/bel");
        let BeliefOps {
            mut ops,
            derivation,
            provenance,
        } = self.writer.belief_ops(
            ctx,
            &plan.new,
            &new_id,
            evidence,
            method,
            plan.entrenchment,
            plan.visibility,
            plan.new_rows,
        );
        let first_edge = ops.len();
        ops.extend(
            decls
                .iter()
                .zip(edges)
                .map(|(decl, edge)| tql::belief_edge_op(decl, &new_id, edge)),
        );
        // AUTHORITATIVE: the successor, its edges and the lineage commit together.
        let written = WrittenBelief {
            id: &new_id,
            evidence,
            derivation,
            provenance: &provenance,
            edges: Some(WrittenEdges {
                first: first_edge,
                decls: &decls,
                edges,
            }),
        };
        self.writer
            .commit_supersede(ctx, &old, &plan, &written, ops, reason, carry)
            .await
    }
}

/// The domain edges a belief write carried, each with its declaration, the op of the
/// first at index `first` and the rest after it.
pub(super) struct WrittenEdges<'a> {
    pub(super) first: usize,
    pub(super) decls: &'a [&'a BeliefEdgeDecl],
    pub(super) edges: &'a [BeliefEdge],
}

/// Rewrites a row-count mismatch on the op of one of the edges `written` into an error
/// naming that edge's relation and each role's key value; any other error is returned
/// unchanged.
pub(super) fn name_failing_edge(err: EpistemicError, written: &WrittenEdges<'_>) -> EpistemicError {
    let Some(m) = RowCountMismatch::from_error(&err) else {
        return err;
    };
    let Some(i) = m.op.checked_sub(written.first) else {
        return err;
    };
    let (Some(decl), Some(edge)) = (written.decls.get(i), written.edges.get(i)) else {
        return err;
    };
    let players = decl
        .roles
        .iter()
        .map(|role| {
            let value = edge
                .players
                .iter()
                .find(|(r, _)| r == role.role)
                .map_or_else(|| "<missing>".to_owned(), |(_, v)| shown(v));
            format!("{} {}={value}", role.role, role.key)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let rows = if m.got == 1 { "row" } else { "rows" };
    EpistemicError::Storage(format!(
        "belief edge {} ({players}) matched {} {rows}; nothing was committed",
        decl.relation, m.got
    ))
}

/// A key value as an error message shows it.
fn shown(v: &GraphValue) -> String {
    match v {
        GraphValue::String(s) => s.clone(),
        GraphValue::Datetime(dt) => dt.to_rfc3339(),
        GraphValue::Double(d) => d.to_string(),
        GraphValue::Long(i) => i.to_string(),
        GraphValue::Boolean(b) => b.to_string(),
        GraphValue::Vector(v) => format!("a vector({})", v.len()),
        GraphValue::WriteStamp => "the write stamp".to_string(),
    }
}

/// Why `extension`, which does not declare relation `rel`, may not write or drop it:
/// another extension declares it, or none does.
fn unowned(registry: &BeliefEdgeRegistry, extension: &str, rel: &str) -> String {
    match registry.owner(rel) {
        Some(owner) => {
            format!("the relation is registered to extension `{owner}`, not `{extension}`")
        }
        None => "no extension declares this relation".to_owned(),
    }
}

/// Refuses a `dropped` list naming a relation `extension` does not declare, one named
/// twice, or one an edge in `edges` also supplies.
fn validate_dropped(
    registry: &BeliefEdgeRegistry,
    extension: &str,
    dropped: &[&str],
    edges: &[BeliefEdge],
) -> Result<()> {
    let invalid = |rel: &str, why: &str| {
        EpistemicError::InvalidInput(format!("dropped relation `{rel}`: {why}"))
    };
    for rel in dropped {
        if registry.decl(extension, rel).is_none() {
            return Err(invalid(rel, &unowned(registry, extension, rel)));
        }
    }
    let mut seen = HashSet::new();
    for rel in dropped {
        if !seen.insert(*rel) {
            return Err(invalid(rel, "named more than once"));
        }
    }
    if let Some(rel) = dropped
        .iter()
        .find(|rel| edges.iter().any(|e| e.relation == **rel))
    {
        return Err(invalid(rel, "also supplied as an edge"));
    }
    Ok(())
}

/// The declaration `edge` is written under, once `edge` is shown to be a relation
/// `extension` owns with each declared role supplied once and only declared, well-typed
/// attributes.
fn validate_edge<'r>(
    registry: &'r BeliefEdgeRegistry,
    extension: &str,
    edge: &BeliefEdge,
) -> Result<&'r BeliefEdgeDecl> {
    let rel = edge.relation.as_str();
    let invalid = |why: String| EpistemicError::InvalidInput(format!("belief edge `{rel}`: {why}"));
    let Some(decl) = registry.decl(extension, rel) else {
        return Err(invalid(unowned(registry, extension, rel)));
    };

    let mut roles = HashSet::new();
    for (role, value) in &edge.players {
        if !decl.roles.iter().any(|r| r.role == role) {
            return Err(invalid(format!("unknown role `{role}`")));
        }
        if matches!(value, GraphValue::Vector(_)) {
            return Err(invalid(format!("role `{role}` key cannot be a vector")));
        }
        if !roles.insert(role.as_str()) {
            return Err(invalid(format!("role `{role}` is supplied more than once")));
        }
    }
    if let Some(missing) = decl.roles.iter().find(|r| !roles.contains(r.role)) {
        return Err(invalid(format!("role `{}` is not supplied", missing.role)));
    }

    let mut attrs = HashSet::new();
    for (attr, value) in &edge.attrs {
        let Some(declared) = decl.owned_attrs.iter().find(|a| a.attr == attr) else {
            return Err(invalid(format!("unknown attribute `{attr}`")));
        };
        if !attrs.insert(attr.as_str()) {
            return Err(invalid(format!(
                "attribute `{attr}` is supplied more than once"
            )));
        }
        if !declared.value.admits(value) {
            return Err(invalid(format!(
                "attribute `{attr}` takes a {} value",
                declared.value.tql()
            )));
        }
    }
    if let Some(missing) = decl
        .owned_attrs
        .iter()
        .find(|a| a.required && !attrs.contains(a.attr))
    {
        return Err(invalid(format!(
            "required attribute `{}` is not supplied",
            missing.attr
        )));
    }
    Ok(decl)
}
