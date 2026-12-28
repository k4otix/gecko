//! Provenance: why a belief is believed, as a DAG of derivations with the origins of
//! each node and, kept apart (invariant 8), the retrieval context that informed it.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::slice;

use gecko_extension_api::ledger::Method;
use gecko_extension_api::{BeliefState, MemId, kebab};
use serde::{Deserialize, Serialize};

use super::observations::receipts;
use super::recalls::recalls;
use super::rows::rows;
use super::{ObservationSummary, ReadScope, SurfacedView, ids};
use crate::items::{self, Kind};
use crate::{Result, row, tql};

/// How far a provenance walk goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenanceBounds {
    /// Derivation hops from the root; 0 is the root alone.
    pub max_depth: usize,
    /// The most nodes, counting the root.
    pub max_nodes: usize,
}

/// The provenance of one belief, as one actor sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProvenanceView {
    pub root: String,
    pub nodes: Vec<ProvNode>,
    pub derivations: Vec<DerivationEdge>,
    pub origins: Vec<OriginLink>,
    /// The recalls that informed a belief in the DAG; episodic context, not evidence.
    pub retrievals: Vec<RetrievalView>,
    /// Whether the bounds left out a node the actor could see.
    pub truncated: bool,
}

/// One memory item in the DAG.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProvNode {
    pub id: String,
    pub kind: NodeKind,
    pub text: Option<String>,
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabBeliefState>")
    )]
    pub state: Option<BeliefState>,
    pub holds_now: Option<bool>,
    /// The call, on an observation node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<ObservationSummary>,
}

/// What a provenance node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum NodeKind {
    Belief,
    Episode,
    Observation,
}

/// One derivation: `derived` drew on `sources` (those the actor can see).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DerivationEdge {
    pub derived: String,
    pub sources: Vec<String>,
    /// The method of the derived belief.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    /// The confidence of the derived belief.
    pub confidence: Option<f64>,
}

/// Where a node came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OriginLink {
    pub memory: String,
    pub origin: Origin,
    /// The `origin-kind` tag, an open set.
    pub kind: Option<String>,
}

/// An origin of a memory item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Origin {
    DocRun { run_id: String },
    Concept { concept_id: String },
    ExternalResource { target_url: String },
}

/// A recall that informed a belief, trimmed to what the actor can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetrievalView {
    pub synthesized: String,
    pub method: Option<String>,
    /// Shown only to the recall's owner, so nobody can count hidden items.
    pub candidate_count: Option<i64>,
    pub surfaced: Vec<SurfacedView>,
}

/// The provenance of belief `id` within `bounds`. An `id` that is hidden, missing or no
/// belief is `NotFound`.
pub async fn provenance(
    scope: &ReadScope<'_>,
    id: &MemId,
    bounds: ProvenanceBounds,
) -> Result<ProvenanceView> {
    let root = slice::from_ref(id);
    let seen = items::visible(scope.snapshot, scope.actor, Kind::BELIEF, root).await?;
    items::require("id", Kind::BELIEF, root, |id| seen.contains(id))?;
    let (found, derivations, truncated) = walk(scope, id, bounds).await?;
    Ok(ProvenanceView {
        root: id.0.clone(),
        nodes: nodes(scope, &found).await?,
        derivations,
        origins: origins(scope, &found).await?,
        retrievals: retrievals(scope, &found).await?,
        truncated,
    })
}

/// Walks derivations breadth-first from `root`: the node ids in visit order, the
/// derivation edges between them, and whether a visible node was left out.
async fn walk(
    scope: &ReadScope<'_>,
    root: &MemId,
    bounds: ProvenanceBounds,
) -> Result<(Vec<MemId>, Vec<DerivationEdge>, bool)> {
    let mut visited = vec![root.clone()];
    let mut seen = BTreeSet::from([root.0.clone()]);
    let mut frontier = visited.clone();
    let mut edges = Vec::new();
    let mut truncated = false;
    let mut depth = 0;
    while !frontier.is_empty() {
        let hops = hop(scope, &frontier).await?;
        let mut next = Vec::new();
        if depth < bounds.max_depth {
            let fresh: BTreeSet<String> = hops
                .iter()
                .flat_map(|h| h.sources.iter())
                .filter(|s| !seen.contains(*s))
                .cloned()
                .collect();
            for s in fresh {
                if visited.len() >= bounds.max_nodes {
                    break;
                }
                visited.push(MemId(s.clone()));
                next.push(MemId(s.clone()));
                seen.insert(s);
            }
        }
        // One rule for both bounds: an edge keeps the sources that are nodes. A source
        // left out by a bound sets `truncated`, and an edge whose every source was left
        // out is not shown, so `sources: []` only ever means the sources are hidden.
        for mut h in hops {
            let total = h.sources.len();
            h.sources.retain(|s| seen.contains(s));
            if h.sources.len() < total {
                truncated = true;
            }
            if total == 0 || !h.sources.is_empty() {
                edges.push(h);
            }
        }
        frontier = next;
        depth += 1;
    }
    edges.sort_by(|a, b| (&a.derived, &a.sources).cmp(&(&b.derived, &b.sources)));
    Ok((visited, edges, truncated))
}

/// The derivations of the beliefs in `frontier`, with the sources the reader may be told of.
pub(super) async fn hop(scope: &ReadScope<'_>, frontier: &[MemId]) -> Result<Vec<DerivationEdge>> {
    tql::reads::provenance::derivations_read(scope.actor, frontier)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| {
            let mut sources = row::list(doc, "sources")?
                .iter()
                .map(|source| row::string(source, "id").map(str::to_owned))
                .collect::<Result<Vec<_>>>()?;
            sources.sort();
            sources.dedup();
            Ok(DerivationEdge {
                derived: row::string(doc, "id")?.to_owned(),
                sources,
                method: row::parsed(doc, "method", Method::from_str)?,
                confidence: row::optional(doc, "confidence", row::double)?,
            })
        })
        .collect()
}

/// The nodes of `found`, by id: beliefs, observations and, what is left, episodes.
async fn nodes(scope: &ReadScope<'_>, found: &[MemId]) -> Result<Vec<ProvNode>> {
    let beliefs = ids(scope.snapshot, tql::reads::provenance::beliefs_read(found)).await?;
    let mut nodes: Vec<ProvNode> = rows(scope, &beliefs, None)
        .await?
        .into_iter()
        .map(|belief| ProvNode {
            id: belief.id,
            kind: NodeKind::Belief,
            text: belief.text,
            state: Some(belief.state),
            holds_now: Some(belief.holds_now),
            observation: None,
        })
        .collect();

    let others: Vec<MemId> = found
        .iter()
        .filter(|id| !beliefs.contains(id))
        .cloned()
        .collect();
    let mut calls = receipts(scope, &others).await?;
    let mut episodes = Vec::new();
    for id in others {
        match calls.remove(&id) {
            Some(view) => {
                let call = view.observation;
                nodes.push(ProvNode {
                    id: id.0,
                    kind: NodeKind::Observation,
                    text: Some(format!("{}:{}", call.extension, call.function)),
                    state: None,
                    holds_now: None,
                    observation: Some(call),
                });
            }
            None => episodes.push(id.0),
        }
    }
    for doc in tql::reads::runs::episodes_read(&episodes)
        .run(scope.snapshot)
        .await?
    {
        nodes.push(ProvNode {
            id: row::string(&doc, "id")?.to_owned(),
            kind: NodeKind::Episode,
            text: Some(row::string(&doc, "title")?.to_owned()),
            state: None,
            holds_now: None,
            observation: None,
        });
    }
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(nodes)
}

/// The origins of every node, one query per origin type.
async fn origins(scope: &ReadScope<'_>, found: &[MemId]) -> Result<Vec<OriginLink>> {
    let mut out = Vec::new();
    for (ty, attribute) in [
        ("doc-run", "run-id"),
        ("concept", "concept-id"),
        ("external-resource", "target-url"),
    ] {
        let read = tql::reads::provenance::origins_read(found, ty, attribute);
        for doc in read.run(scope.snapshot).await? {
            let value = row::string(&doc, "origin")?.to_owned();
            out.push(OriginLink {
                memory: row::string(&doc, "id")?.to_owned(),
                origin: match ty {
                    "doc-run" => Origin::DocRun { run_id: value },
                    "concept" => Origin::Concept { concept_id: value },
                    _ => Origin::ExternalResource { target_url: value },
                },
                kind: row::optional(&doc, "kind", row::string)?.map(str::to_owned),
            });
        }
    }
    out.sort_by(|a, b| (&a.memory, &a.origin, &a.kind).cmp(&(&b.memory, &b.origin, &b.kind)));
    out.dedup();
    Ok(out)
}

/// The recalls that informed each belief node, trimmed to what the actor can see. Whoever
/// sees a belief sees the recalls that informed it.
async fn retrievals(scope: &ReadScope<'_>, found: &[MemId]) -> Result<Vec<RetrievalView>> {
    let mut informed = Vec::new();
    for doc in tql::reads::provenance::informed_by_read(found)
        .run(scope.snapshot)
        .await?
    {
        let belief = row::string(&doc, "id")?.to_owned();
        informed.push((belief, MemId::from(row::string(&doc, "recall")?)));
    }
    let distinct: BTreeSet<&MemId> = informed.iter().map(|(_, recall)| recall).collect();
    let distinct: Vec<MemId> = distinct.into_iter().cloned().collect();
    let by_id: HashMap<_, _> = recalls(scope, &distinct).await?;
    let mut out: Vec<RetrievalView> = informed
        .into_iter()
        .filter_map(|(synthesized, id)| {
            by_id.get(&id).map(|recall| RetrievalView {
                synthesized,
                method: recall.method.clone(),
                candidate_count: recall.candidate_count,
                surfaced: recall.surfaced.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.synthesized
            .cmp(&b.synthesized)
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.candidate_count.cmp(&b.candidate_count))
            .then_with(|| surfaced_order(&a.surfaced, &b.surfaced))
    });
    Ok(out)
}

/// A total order over two recalls' surfaced lists: item by item on id, use and
/// similarity, then by length.
fn surfaced_order(a: &[SurfacedView], b: &[SurfacedView]) -> Ordering {
    let similarity = |s: &SurfacedView| s.similarity.unwrap_or(f64::NEG_INFINITY);
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            x.id.cmp(&y.id)
                .then_with(|| x.was_used.cmp(&y.was_used))
                .then_with(|| similarity(x).total_cmp(&similarity(y)))
        })
        .find(|o| o.is_ne())
        .unwrap_or_else(|| a.len().cmp(&b.len()))
}
