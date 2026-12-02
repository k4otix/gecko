//! Provenance: why a belief is believed, as a DAG of derivations with the origins of
//! each node and, kept apart (invariant 8), the retrieval context that informed it.

use std::collections::{BTreeSet, HashMap};

use gecko_extension_api::{BeliefState, DerivationMethod, EpistemicError, kebab};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::list::{Contested, rows};
use super::{ReadScope, Result, id_params, per_id, target_visible};
use crate::tql::visible_to_actor;
use crate::writer::{f64_field, required_str};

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
pub struct ProvNode {
    pub id: String,
    pub kind: NodeKind,
    pub text: Option<String>,
    #[serde(default, with = "kebab::option")]
    pub state: Option<BeliefState>,
    pub holds_now: Option<bool>,
}

/// What a provenance node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeKind {
    Belief,
    Episode,
    Anomaly,
}

/// One derivation: `derived` drew on `sources` (those the actor can see).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DerivationEdge {
    pub derived: String,
    pub sources: Vec<String>,
    #[serde(with = "kebab")]
    pub method: DerivationMethod,
    pub confidence: Option<f64>,
}

/// Where a node came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OriginLink {
    pub memory: String,
    pub origin: Origin,
    /// The `origin-kind` tag, an open set.
    pub kind: Option<String>,
}

/// An origin of a memory item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Origin {
    DocRun { run_id: String },
    Concept { concept_id: String },
    ExternalResource { target_url: String },
}

/// A recall that informed a belief, trimmed to what the actor can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetrievalView {
    pub synthesized: String,
    pub method: Option<String>,
    /// Shown only to the recall's owner, so nobody can count hidden items.
    pub candidate_count: Option<i64>,
    pub surfaced: Vec<SurfacedView>,
}

/// One visible item a recall surfaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfacedView {
    pub id: String,
    pub similarity: Option<f64>,
    pub was_used: Option<bool>,
}

/// The provenance of belief `id`; `None` when it does not exist, is hidden from the
/// actor, or is not a belief.
pub async fn provenance(
    scope: &ReadScope<'_>,
    id: &str,
    bounds: ProvenanceBounds,
) -> Result<Option<ProvenanceView>> {
    if !target_visible(scope, id).await? {
        return Ok(None);
    }
    let (ids, derivations, truncated) = walk(scope, id, bounds).await?;
    Ok(Some(ProvenanceView {
        root: id.to_string(),
        nodes: nodes(scope, &ids).await?,
        derivations,
        origins: origins(scope, &ids).await?,
        retrievals: retrievals(scope, &ids).await?,
        truncated,
    }))
}

/// One derivation of a frontier node, with its visible sources.
struct Hop {
    derived: String,
    sources: Vec<String>,
    method: DerivationMethod,
    confidence: Option<f64>,
}

/// Walks derivations breadth-first from `root`: the node ids in visit order, the
/// derivation edges between them, and whether a visible node was left out.
async fn walk(
    scope: &ReadScope<'_>,
    root: &str,
    bounds: ProvenanceBounds,
) -> Result<(Vec<String>, Vec<DerivationEdge>, bool)> {
    let mut visited: Vec<String> = vec![root.to_string()];
    let mut seen: BTreeSet<String> = visited.iter().cloned().collect();
    let mut frontier = visited.clone();
    let mut edges = Vec::new();
    let mut truncated = false;
    let mut depth = 0;
    while !frontier.is_empty() {
        let hops = hop(scope, &frontier).await?;
        if depth == bounds.max_depth {
            // Not walked further: a derivation whose sources are all in the graph is
            // still an edge between shown nodes; one reaching past it is left out.
            for h in hops {
                if h.sources.iter().all(|s| seen.contains(s)) {
                    edges.push(DerivationEdge {
                        derived: h.derived,
                        sources: h.sources,
                        method: h.method,
                        confidence: h.confidence,
                    });
                } else {
                    truncated = true;
                }
            }
            break;
        }
        let fresh: BTreeSet<String> = hops
            .iter()
            .flat_map(|h| h.sources.iter())
            .filter(|s| !seen.contains(*s))
            .cloned()
            .collect();
        let mut next = Vec::new();
        for s in fresh {
            if visited.len() >= bounds.max_nodes {
                truncated = true;
                break;
            }
            seen.insert(s.clone());
            visited.push(s.clone());
            next.push(s);
        }
        for h in hops {
            edges.push(DerivationEdge {
                sources: h.sources.into_iter().filter(|s| seen.contains(s)).collect(),
                derived: h.derived,
                method: h.method,
                confidence: h.confidence,
            });
        }
        frontier = next;
        depth += 1;
    }
    edges.sort_by(|a, b| (&a.derived, &a.sources).cmp(&(&b.derived, &b.sources)));
    Ok((visited, edges, truncated))
}

/// The derivations of each node in `frontier`, with their sources the actor can see.
async fn hop(scope: &ReadScope<'_>, frontier: &[String]) -> Result<Vec<Hop>> {
    let mut p = id_params();
    p.s("aid", scope.actor.0.clone());
    let body = format!(
        "match $x isa memory-item, has concept-id $xid; $xid == $id;
               $d isa derivation, links (derived: $x), has derivation-method $m;
         fetch {{
           \"id\": $xid, \"m\": $m, \"c\": $d.confidence,
           \"src\": [ match $d links (source: $s); $s has concept-id $sid;
                      {}
                      fetch {{ \"s\": $sid }}; ]
         }};",
        visible_to_actor("$s", "s")
    );
    let by_id = per_id(scope, frontier, p, &body).await?;
    let mut out = Vec::new();
    for (derived, docs) in by_id {
        for d in docs {
            let m = required_str(&d, "m")?;
            let method = DerivationMethod::from_str(&m).ok_or_else(|| {
                EpistemicError::Storage(format!("unknown derivation-method `{m}`"))
            })?;
            let mut sources = super::sub_strings(&d, "src", "s");
            sources.sort();
            sources.dedup();
            out.push(Hop {
                derived: derived.clone(),
                sources,
                method,
                confidence: f64_field(&d, "c"),
            });
        }
    }
    out.sort_by(|a, b| (&a.derived, &a.sources).cmp(&(&b.derived, &b.sources)));
    Ok(out)
}

/// The ids among `ids` that are of type `ty`.
async fn of_type(scope: &ReadScope<'_>, ids: &[String], ty: &str) -> Result<BTreeSet<String>> {
    let body = format!(
        "match $n isa {ty}, has concept-id $nid; $nid == $id; fetch {{ \"id\": $nid, \"t\": $n.title }};"
    );
    Ok(per_id(scope, ids, id_params(), &body)
        .await?
        .into_keys()
        .collect())
}

async fn nodes(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<ProvNode>> {
    let texts = per_id(
        scope,
        ids,
        id_params(),
        "match $n isa memory-item, has concept-id $nid; $nid == $id;
         fetch { \"id\": $nid, \"t\": $n.title };",
    )
    .await?;
    let beliefs = of_type(scope, ids, "belief").await?;
    let episodes = of_type(scope, ids, "episode").await?;
    let belief_ids: Vec<String> = ids
        .iter()
        .filter(|i| beliefs.contains(*i))
        .cloned()
        .collect();
    let belief_rows: HashMap<String, _> = rows(scope, &belief_ids, Contested::Skip)
        .await?
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    let mut out: Vec<ProvNode> = ids
        .iter()
        .map(|id| {
            let row = belief_rows.get(id);
            ProvNode {
                id: id.clone(),
                kind: if beliefs.contains(id) {
                    NodeKind::Belief
                } else if episodes.contains(id) {
                    NodeKind::Episode
                } else {
                    NodeKind::Anomaly
                },
                text: texts
                    .get(id)
                    .and_then(|d| d.first())
                    .and_then(|d| d.get("t"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                state: row.map(|r| r.state),
                holds_now: row.map(|r| r.holds_now),
            }
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// The origins of every node, one query per origin type.
async fn origins(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<OriginLink>> {
    let mut out = Vec::new();
    for (ty, attr) in [
        ("doc-run", "run-id"),
        ("concept", "concept-id"),
        ("external-resource", "target-url"),
    ] {
        let body = format!(
            "match $n isa memory-item, has concept-id $nid; $nid == $id;
                   $l isa source-link, links (memory: $n, origin: $o);
                   $o isa {ty}, has {attr} $v;
             fetch {{ \"id\": $nid, \"v\": $v, \"kind\": $l.origin-kind }};"
        );
        for (memory, docs) in per_id(scope, ids, id_params(), &body).await? {
            for d in docs {
                let v = required_str(&d, "v")?;
                out.push(OriginLink {
                    memory: memory.clone(),
                    origin: match ty {
                        "doc-run" => Origin::DocRun { run_id: v },
                        "concept" => Origin::Concept { concept_id: v },
                        _ => Origin::ExternalResource { target_url: v },
                    },
                    kind: d.get("kind").and_then(Value::as_str).map(str::to_string),
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.memory, &a.origin, &a.kind).cmp(&(&b.memory, &b.origin, &b.kind)));
    out.dedup();
    Ok(out)
}

/// The recalls that informed each belief node, trimmed to what the actor can see.
async fn retrievals(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<RetrievalView>> {
    let mut p = id_params();
    p.s("aid", scope.actor.0.clone());
    let body = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               informs-synthesis (retrieval: $re, synthesized: $b);
               $re isa retrieval-event;
         fetch {{
           \"id\": $bid, \"method\": $re.retrieval-method, \"cc\": $re.candidate-count,
           \"mine\": [ match $own isa ownership, links (owned: $re, owner: $oa);
                       $oa has agent-id $oaid; $oaid == $aid;
                       fetch {{ \"y\": $oaid }}; ],
           \"surfaced\": [ match $sf isa surfaced, links (surfacer: $re, item: $it);
                           $it has concept-id $itid;
                           {}
                           fetch {{ \"id\": $itid, \"sim\": $sf.similarity-score,
                                    \"used\": $sf.was-used }}; ]
         }};",
        visible_to_actor("$it", "sv")
    );
    let mut out = Vec::new();
    for (synthesized, docs) in per_id(scope, ids, p, &body).await? {
        for d in docs {
            let mine = d
                .get("mine")
                .and_then(Value::as_array)
                .is_some_and(|m| !m.is_empty());
            let mut surfaced: Vec<SurfacedView> = d
                .get("surfaced")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|s| {
                            Ok(SurfacedView {
                                id: required_str(s, "id")?,
                                similarity: f64_field(s, "sim"),
                                was_used: s.get("used").and_then(Value::as_bool),
                            })
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            surfaced.sort_by(|a, b| a.id.cmp(&b.id));
            out.push(RetrievalView {
                synthesized: synthesized.clone(),
                method: d.get("method").and_then(Value::as_str).map(str::to_string),
                candidate_count: if mine {
                    d.get("cc").and_then(Value::as_i64)
                } else {
                    None
                },
                surfaced,
            });
        }
    }
    out.sort_by(|a, b| {
        let key = |r: &RetrievalView| {
            (
                r.synthesized.clone(),
                r.method.clone(),
                r.surfaced.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
            )
        };
        key(a).cmp(&key(b))
    });
    Ok(out)
}
