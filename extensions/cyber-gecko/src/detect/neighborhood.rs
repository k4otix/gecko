//! The STIX neighborhood: a capped one- or two-hop typed ego-graph around a seed
//! concept, over the STIX relations and the detection claims holding at a point.
//!
//! The walk reads slim rows (ids, exact types and liveness, or a claim's belief
//! fields) per hop, ranks and admits the new neighbors up to the node cap, and only
//! then reads the admitted nodes' display fields, so a hub's unadmitted neighbors
//! cost no title or ATT&CK id read.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BitemporalPoint, DateTime, GraphReader, GraphValue};
use serde_json::Value;

use super::detections::parse_dt;
use super::matrix::claim_order;
use super::point::holds;
use super::{
    ClaimCell, DetectError, EdgeClaim, EdgeKind, GraphEdge, GraphNode, Neighborhood,
    NeighborhoodBasis, NeighborhoodRequest, ReferenceBasis, Truncation, field, is_human_verified,
    method, opt_str,
};
use crate::stix::{RelShape, relation_shape};

/// The type of a plain document concept; matched as a supertype in a query and compared
/// as an exact type when classifying a node.
pub(super) const PLAIN_CONCEPT: &str = "concept";

/// The exact type of an ATT&CK technique, the only player of `detected-technique`.
pub(super) const TECHNIQUE: &str = "attack-pattern";

/// The exact type of the concept with an id; no row when no concept has it.
const TYPE_READ: &str = "given $id: string; \
     match $c isa concept, has concept-id $cid; $cid == $id; \
           $c isa! $t; let $et = label($t); \
     fetch { \"entity_type\": $et };";

/// Every admitted node's title and retirement.
const TITLE_READ: &str = "given $id: string; \
     match $c isa concept, has concept-id $cid; $cid == $id; \
     fetch { \"concept_id\": $cid, \"title\": $c.title, \"retired_at\": $c.retired-at };";

/// Every admitted cyber node's ATT&CK ids and flags.
const CYBER_READ: &str = "given $id: string; \
     match $o isa cyber-object, has concept-id $cid; $cid == $id; \
     fetch { \"concept_id\": $cid, \"attack_id\": $o.attack-id, \
             \"retired_attack_id\": $o.retired-attack-id, \"revoked\": $o.revoked, \
             \"deprecated\": $o.deprecated };";

/// Which end of a relation the frontier node plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The source: the edge leads away from the frontier.
    Out,
    /// The target: the edge leads into the frontier.
    In,
}

/// One relation the walk found from a frontier node.
struct Found {
    kind: EdgeKind,
    side: Side,
    source: String,
    target: String,
    neighbor: String,
    neighbor_type: String,
    /// The neighbor's liveness, read only over typed relations.
    neighbor_live: Option<bool>,
    claim: Option<ClaimCell>,
}

impl Found {
    /// Whether the edge admits its neighbor whatever its liveness: a claim, either
    /// way, or a `revoked-by` reached from the revoked side.
    fn exempt(&self) -> bool {
        self.kind == EdgeKind::TechniqueDetection
            || (self.kind == EdgeKind::RevokedBy && self.side == Side::Out)
    }
}

/// An admitted node before enrichment.
struct Admitted {
    entity_type: String,
    hop: u8,
}

/// A candidate edge by (kind, source, target), with its claims by belief id.
type Candidates = BTreeMap<(EdgeKind, String, String), BTreeMap<String, ClaimCell>>;

/// The neighborhood of `req.seed` at `point` as `actor` sees it: the seed, the
/// neighbors admitted hop by hop up to `req.max_nodes`, and the edges among them up
/// to `req.max_edges`. An unknown seed is [`DetectError::NotFound`].
pub async fn neighborhood(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &NeighborhoodRequest,
) -> Result<Neighborhood, DetectError> {
    let seed_type = concept_type(graph, &req.seed).await?;
    let mut admitted: BTreeMap<String, Admitted> = BTreeMap::new();
    admitted.insert(
        req.seed.clone(),
        Admitted {
            entity_type: seed_type,
            hop: 0,
        },
    );
    let mut candidates: Candidates = BTreeMap::new();
    let mut omitted: BTreeSet<String> = BTreeSet::new();

    // Set when the cap stops a planned hop from running.
    let mut hop_skipped = false;
    for hop in 1..=req.hops.get() {
        if admitted.len() >= req.max_nodes {
            hop_skipped = true;
            break;
        }
        let frontier: BTreeMap<String, String> = admitted
            .iter()
            .filter(|(_, a)| a.hop == hop - 1)
            .map(|(id, a)| (id.clone(), a.entity_type.clone()))
            .collect();
        let found = walk_reads(graph, actor, point, &req.edges, &frontier).await?;

        // Each new neighbor's best edge kind and exact type.
        let mut reached: BTreeMap<String, (EdgeKind, String)> = BTreeMap::new();
        for f in found {
            // Liveness gates admission only: an edge to a dead node admitted some
            // other way is still returned.
            let admits = req.include_retired || f.exempt() || f.neighbor_live != Some(false);
            if admits && !admitted.contains_key(&f.neighbor) {
                reached
                    .entry(f.neighbor.clone())
                    .and_modify(|(kind, _)| *kind = (*kind).min(f.kind))
                    .or_insert((f.kind, f.neighbor_type.clone()));
            }
            let claims = candidates.entry((f.kind, f.source, f.target)).or_default();
            if let Some(claim) = f.claim {
                claims.insert(claim.belief_id.clone(), claim);
            }
        }
        let mut ranked: Vec<(EdgeKind, String, String)> = reached
            .into_iter()
            .map(|(id, (kind, entity_type))| (kind, id, entity_type))
            .collect();
        ranked.sort();
        for (_, id, entity_type) in ranked {
            if admitted.len() < req.max_nodes {
                admitted.insert(id, Admitted { entity_type, hop });
            } else {
                omitted.insert(id);
            }
        }
    }

    let mut edges = Vec::new();
    for ((kind, source, target), claims) in candidates {
        if admitted.contains_key(&source) && admitted.contains_key(&target) {
            edges.push(graph_edge(kind, source, target, claims)?);
        }
    }
    let omitted_edges = edges.len().saturating_sub(req.max_edges);
    edges.truncate(req.max_edges);

    let nodes = enrich(graph, admitted).await?;
    Ok(Neighborhood {
        basis: NeighborhoodBasis {
            claims: point.basis(),
            attack: ReferenceBasis::Current,
            documents: ReferenceBasis::Current,
        },
        seed: req.seed.clone(),
        hops: req.hops.get(),
        nodes,
        edges,
        truncated: Truncation {
            nodes: hop_skipped || !omitted.is_empty(),
            edges: omitted_edges > 0,
            omitted_nodes: u32::try_from(omitted.len()).unwrap_or(u32::MAX),
            omitted_edges: u32::try_from(omitted_edges).unwrap_or(u32::MAX),
        },
    })
}

/// The exact type of the concept `id`, or not found when no concept has it.
pub(super) async fn concept_type(graph: &dyn GraphReader, id: &str) -> Result<String, DetectError> {
    let rows = graph
        .read(TYPE_READ, &["id".into()], &[GraphValue::from(id)])
        .await?;
    match rows.first() {
        Some(row) => field(row, "entity_type"),
        None => Err(DetectError::NotFound {
            resource: "concept".into(),
            id: id.to_string(),
            message: format!("no concept '{id}' in the graph"),
        }),
    }
}

/// Every relation of an `edges` kind from the `frontier` nodes (id → exact type),
/// each read run only over the nodes whose type can play its frontier role.
async fn walk_reads(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    edges: &BTreeSet<EdgeKind>,
    frontier: &BTreeMap<String, String>,
) -> Result<Vec<Found>, DetectError> {
    let bucket = |plays: &dyn Fn(&str) -> bool| -> Vec<&str> {
        frontier
            .iter()
            .filter(|(_, ty)| plays(ty))
            .map(|(id, _)| id.as_str())
            .collect()
    };
    let mut found = Vec::new();
    for kind in edges.iter().copied() {
        if kind == EdgeKind::TechniqueDetection {
            for side in [Side::Out, Side::In] {
                let ids = match side {
                    Side::Out => bucket(&|_| true),
                    Side::In => bucket(&|ty| ty == TECHNIQUE),
                };
                found.extend(claim_read(graph, actor, point, side, &ids).await?);
            }
            continue;
        }
        let shape = relation_shape(kind.relation()).ok_or_else(|| {
            DetectError::Internal(format!("no relation shape for edge kind {}", kind.as_str()))
        })?;
        for side in [Side::Out, Side::In] {
            let players = match side {
                Side::Out => shape.source_players,
                Side::In => shape.target_players,
            };
            let ids = bucket(&|ty| players.contains(&ty));
            found.extend(typed_read(graph, kind, &shape, side, &ids).await?);
        }
    }
    Ok(found)
}

/// The `kind` relations whose `side` end is one of `ids`, with each neighbor's exact
/// type and liveness. Every player of a typed relation is a `cyber-object`.
async fn typed_read(
    graph: &dyn GraphReader,
    kind: EdgeKind,
    shape: &RelShape,
    side: Side,
    ids: &[&str],
) -> Result<Vec<Found>, DetectError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (mine, theirs) = match side {
        Side::Out => (shape.source_role, shape.target_role),
        Side::In => (shape.target_role, shape.source_role),
    };
    let query = format!(
        "given $id: string; \
         match $f isa cyber-object, has concept-id $fid; $fid == $id; \
               {} ({mine}: $f, {theirs}: $n); \
               $n isa! $nt; let $net = label($nt); \
         fetch {{ \"frontier\": $fid, \"neighbor\": $n.concept-id, \"entity_type\": $net, \
                 \"revoked\": $n.revoked, \"deprecated\": $n.deprecated, \
                 \"retired_at\": $n.retired-at }};",
        shape.relation
    );
    let rows: Vec<Vec<GraphValue>> = ids.iter().map(|id| vec![GraphValue::from(*id)]).collect();
    let docs = graph.read_rows(&query, &["id".into()], &rows).await?;
    docs.iter()
        .map(|row| {
            let mut f = found(kind, side, row)?;
            f.neighbor_live = Some(
                !flag(row, "revoked")? && !flag(row, "deprecated")? && !present(row, "retired_at"),
            );
            Ok(f)
        })
        .collect()
}

/// The claims holding at `point`, visible to `actor`, whose `side` end is one of
/// `ids`: outgoing from a frontier node as detecting logic, or incoming to a frontier
/// technique. The neighbor's cyber attributes are never read here.
async fn claim_read(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    side: Side,
    ids: &[&str],
) -> Result<Vec<Found>, DetectError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (frontier_type, mine, theirs) = match side {
        Side::Out => (PLAIN_CONCEPT, "detecting-logic", "detected-technique"),
        Side::In => (TECHNIQUE, "detected-technique", "detecting-logic"),
    };
    let query = format!(
        "given {}, $actor: string, $id: string; \
         match $f isa {frontier_type}, has concept-id $fid; $fid == $id; \
               technique-detection ({mine}: $f, {theirs}: $n, detection-claim: $b); \
               {} {} \
               $n isa! $nt; let $net = label($nt); \
         fetch {{ \"frontier\": $fid, \"neighbor\": $n.concept-id, \"entity_type\": $net, \
                 \"belief_id\": $b.concept-id, \"method\": $b.method, \
                 \"confidence\": $b.confidence }};",
        point.given_decls(),
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor")
    );
    let (mut names, values) = point.params();
    names.push("actor".into());
    names.push("id".into());
    let rows: Vec<Vec<GraphValue>> = ids
        .iter()
        .map(|id| {
            let mut row = values.clone();
            row.push(GraphValue::from(actor.0.as_str()));
            row.push(GraphValue::from(*id));
            row
        })
        .collect();
    let docs = graph.read_rows(&query, &names, &rows).await?;
    docs.iter()
        .map(|row| {
            let mut f = found(EdgeKind::TechniqueDetection, side, row)?;
            let confidence = match row.get("confidence") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_f64().ok_or_else(|| malformed(row, "confidence"))?),
            };
            f.claim = Some(ClaimCell {
                belief_id: field(row, "belief_id")?,
                logic_id: f.source.clone(),
                entrenchment: method(row)?.tier(),
                confidence,
            });
            Ok(f)
        })
        .collect()
}

/// A walk row's frontier, neighbor and neighbor type, as an edge in its canonical
/// direction.
fn found(kind: EdgeKind, side: Side, row: &Value) -> Result<Found, DetectError> {
    let frontier = field(row, "frontier")?;
    let neighbor = field(row, "neighbor")?;
    let (source, target) = match side {
        Side::Out => (frontier, neighbor.clone()),
        Side::In => (neighbor.clone(), frontier),
    };
    Ok(Found {
        kind,
        side,
        source,
        target,
        neighbor,
        neighbor_type: field(row, "entity_type")?,
        neighbor_live: None,
        claim: None,
    })
}

/// `row`'s boolean `name`: false when absent or null, an error when not a boolean.
fn flag(row: &Value, name: &str) -> Result<bool, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(malformed(row, name)),
    }
}

/// Whether `row` has a non-null `name`.
fn present(row: &Value, name: &str) -> bool {
    row.get(name).is_some_and(|v| !v.is_null())
}

fn malformed(row: &Value, name: &str) -> DetectError {
    DetectError::Malformed(format!(
        "a neighborhood row has a wrongly typed `{name}`: {row}"
    ))
}

/// The edge `(kind, source, target)`; a claim edge carries its claims' count, the
/// strongest by [`claim_order`], and whether any is human-verified.
fn graph_edge(
    kind: EdgeKind,
    source: String,
    target: String,
    claims: BTreeMap<String, ClaimCell>,
) -> Result<GraphEdge, DetectError> {
    Ok(match kind {
        EdgeKind::TechniqueDetection => {
            let mut cells: Vec<ClaimCell> = claims.into_values().collect();
            cells.sort_by(claim_order);
            let human_verified = cells.iter().any(|c| is_human_verified(c.entrenchment));
            let claim_count = u32::try_from(cells.len()).unwrap_or(u32::MAX);
            let strongest = cells.into_iter().next().ok_or_else(|| {
                DetectError::Internal(format!("a claim edge {source} → {target} has no claim"))
            })?;
            GraphEdge::TechniqueDetection {
                source,
                target,
                claim_count,
                human_verified,
                strongest: EdgeClaim {
                    belief_id: strongest.belief_id,
                    entrenchment: strongest.entrenchment,
                    confidence: strongest.confidence,
                },
            }
        }
        EdgeKind::SubtechniqueOf => GraphEdge::SubtechniqueOf { source, target },
        EdgeKind::RevokedBy => GraphEdge::RevokedBy { source, target },
        EdgeKind::AttributedTo => GraphEdge::AttributedTo { source, target },
        EdgeKind::Uses => GraphEdge::Uses { source, target },
        EdgeKind::Mitigates => GraphEdge::Mitigates { source, target },
        EdgeKind::Indicates => GraphEdge::Indicates { source, target },
        EdgeKind::TechniqueTactic => GraphEdge::TechniqueTactic { source, target },
    })
}

/// A concept's title and when a sync retired it.
#[derive(Debug, Clone)]
pub(super) struct ConceptTitle {
    pub(super) title: Option<String>,
    pub(super) retired_at: Option<DateTime>,
}

/// The titles of the concepts `ids`, by concept id.
pub(super) async fn titles(
    graph: &dyn GraphReader,
    ids: impl Iterator<Item = &String>,
) -> Result<BTreeMap<String, ConceptTitle>, DetectError> {
    let rows: Vec<Vec<GraphValue>> = ids.map(|id| vec![GraphValue::from(id.as_str())]).collect();
    graph
        .read_rows(TITLE_READ, &["id".into()], &rows)
        .await?
        .iter()
        .map(|row| {
            let concept = ConceptTitle {
                title: opt_str(row, "title"),
                retired_at: parse_dt(row, "retired_at")?,
            };
            Ok((field(row, "concept_id")?, concept))
        })
        .collect()
}

/// The admitted nodes with their display fields and liveness, by hop then concept
/// id: every node's title and retirement, then the cyber nodes' ATT&CK ids and flags.
async fn enrich(
    graph: &dyn GraphReader,
    admitted: BTreeMap<String, Admitted>,
) -> Result<Vec<GraphNode>, DetectError> {
    let titles = titles(graph, admitted.keys()).await?;
    let cyber_ids: Vec<Vec<GraphValue>> = admitted
        .iter()
        .filter(|(_, a)| a.entity_type != PLAIN_CONCEPT)
        .map(|(id, _)| vec![GraphValue::from(id.as_str())])
        .collect();
    let cyber = if cyber_ids.is_empty() {
        BTreeMap::new()
    } else {
        graph
            .read_rows(CYBER_READ, &["id".into()], &cyber_ids)
            .await?
            .into_iter()
            .map(|doc| Ok((field(&doc, "concept_id")?, doc)))
            .collect::<Result<_, DetectError>>()?
    };

    let mut nodes = admitted
        .into_iter()
        .map(|(id, a)| {
            let concept = titles.get(&id).ok_or_else(|| {
                DetectError::Malformed(format!("the admitted node '{id}' has no concept row"))
            })?;
            let obj = cyber.get(&id);
            let cyber_flag = |name: &str| obj.map_or(Ok(false), |o| flag(o, name));
            let live = concept.retired_at.is_none()
                && !cyber_flag("revoked")?
                && !cyber_flag("deprecated")?;
            Ok(GraphNode {
                title: concept.title.clone(),
                attack_id: obj.and_then(|o| opt_str(o, "attack_id")),
                retired_attack_id: obj.and_then(|o| opt_str(o, "retired_attack_id")),
                concept_id: id,
                entity_type: a.entity_type,
                live,
                hop: a.hop,
            })
        })
        .collect::<Result<Vec<GraphNode>, DetectError>>()?;
    nodes.sort_by(|a, b| (a.hop, &a.concept_id).cmp(&(b.hop, &b.concept_id)));
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testing::ScriptedReader;
    use crate::detect::{GraphEdge, GraphNode, is_human_verified};
    use gecko_extension_api::GraphValue;
    use gecko_extension_api::ledger::Tier;
    use serde_json::{Value, json};

    const G: &str = "stix/intrusion-set/g";
    const RULE: &str = "rules/r";

    fn point() -> BitemporalPoint {
        BitemporalPoint::Present {
            now: chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
                .unwrap()
                .to_utc(),
        }
    }

    fn actor() -> ActorId {
        ActorId("human:test".into())
    }

    fn req(seed: &str, hops: u8) -> NeighborhoodRequest {
        NeighborhoodRequest::new(seed, Some(hops), None, None, None, None).expect("request")
    }

    fn tech(n: u32) -> String {
        format!("stix/attack-pattern/t{n}")
    }

    /// The seed read's reply: the seed's exact type.
    fn seed_row(ty: &str) -> Vec<Value> {
        vec![json!({ "entity_type": ty })]
    }

    /// A typed-relation row found from `frontier`.
    fn rel(frontier: &str, neighbor: &str, ty: &str, live: bool) -> Value {
        json!({ "frontier": frontier, "neighbor": neighbor, "entity_type": ty,
                "revoked": !live, "deprecated": false, "retired_at": null })
    }

    /// A claim row found from `frontier`.
    fn claim(
        frontier: &str,
        neighbor: &str,
        ty: &str,
        belief: &str,
        method: &str,
        confidence: f64,
    ) -> Value {
        json!({ "frontier": frontier, "neighbor": neighbor, "entity_type": ty,
                "belief_id": belief, "method": method, "confidence": confidence })
    }

    /// The two enrichment reads' replies over the admitted `nodes` (id, type): one
    /// title reply per node, then one cyber reply per non-`concept` node, each in id
    /// order. A node in `dead` is revoked, with a retired ATT&CK id.
    fn enrichment(nodes: &[(&str, &str)], dead: &[&str]) -> Vec<Vec<Value>> {
        let mut nodes = nodes.to_vec();
        nodes.sort();
        let mut replies: Vec<Vec<Value>> = nodes
            .iter()
            .map(|(id, _)| {
                vec![json!({ "concept_id": id, "title": format!("title of {id}"),
                                        "retired_at": null })]
            })
            .collect();
        for (id, ty) in &nodes {
            if *ty == "concept" {
                continue;
            }
            let is_dead = dead.contains(id);
            replies.push(vec![json!({
                "concept_id": id,
                "attack_id": if is_dead { None } else { Some(format!("A-{id}")) },
                "retired_attack_id": if is_dead { Some(format!("R-{id}")) } else { None },
                "revoked": is_dead, "deprecated": false })]);
        }
        replies
    }

    fn script(parts: Vec<Vec<Vec<Value>>>) -> ScriptedReader {
        ScriptedReader::new(parts.into_iter().flatten().collect())
    }

    fn empties(n: usize) -> Vec<Vec<Value>> {
        vec![vec![]; n]
    }

    async fn run(graph: &ScriptedReader, req: &NeighborhoodRequest) -> Neighborhood {
        neighborhood(graph, &actor(), &point(), req)
            .await
            .expect("neighborhood")
    }

    fn node_ids(n: &Neighborhood) -> Vec<(u8, &str)> {
        n.nodes
            .iter()
            .map(|g| (g.hop, g.concept_id.as_str()))
            .collect()
    }

    fn ends(edge: &GraphEdge) -> (&str, &str) {
        match edge {
            GraphEdge::TechniqueDetection { source, target, .. }
            | GraphEdge::SubtechniqueOf { source, target }
            | GraphEdge::RevokedBy { source, target }
            | GraphEdge::AttributedTo { source, target }
            | GraphEdge::Uses { source, target }
            | GraphEdge::Mitigates { source, target }
            | GraphEdge::Indicates { source, target }
            | GraphEdge::TechniqueTactic { source, target } => (source, target),
        }
    }

    fn invalid_field(err: DetectError) -> String {
        match err {
            DetectError::InvalidInput { field, .. } => field,
            other => panic!("not an InvalidInput: {other}"),
        }
    }

    #[test]
    fn neighborhood_request_refuses_bad_input() {
        let long = "x".repeat(1025);
        let bad = |seed: &str, hops, edges, max_nodes, max_edges| {
            invalid_field(
                NeighborhoodRequest::new(seed, hops, edges, None, max_nodes, max_edges)
                    .expect_err("refused"),
            )
        };
        assert_eq!(bad("", None, None, None, None), "id");
        assert_eq!(bad(&long, None, None, None, None), "id");
        assert_eq!(bad("c", Some(3), None, None, None), "hops");
        assert_eq!(bad("c", Some(0), None, None, None), "hops");
        assert_eq!(bad("c", None, Some(""), None, None), "edges");
        assert_eq!(bad("c", None, Some("uses,uses"), None, None), "edges");
        assert_eq!(bad("c", None, Some("concept-link"), None, None), "edges");
        assert_eq!(bad("c", None, None, Some(1), None), "max_nodes");
        assert_eq!(bad("c", None, None, Some(501), None), "max_nodes");
        assert_eq!(bad("c", None, None, None, Some(0)), "max_edges");
        assert_eq!(bad("c", None, None, None, Some(2001)), "max_edges");
        let ok = NeighborhoodRequest::new(&"x".repeat(1024), None, None, None, None, None)
            .expect("defaults");
        assert_eq!(ok.hops, crate::detect::Hops::One);
        assert_eq!(ok.edges.len(), 7);
        assert!(!ok.edges.contains(&crate::detect::EdgeKind::TechniqueTactic));
        assert_eq!(
            (ok.max_nodes, ok.max_edges, ok.include_retired),
            (150, 600, false)
        );
        let picked = NeighborhoodRequest::new(
            "c",
            Some(2),
            Some("uses, technique-tactic"),
            Some(true),
            Some(2),
            Some(1),
        )
        .expect("picked");
        assert_eq!(picked.edges.len(), 2);
        assert_eq!(picked.hops.get(), 2);
    }

    #[tokio::test]
    async fn a_rule_seed_issues_one_walk_read() {
        let t1 = tech(1);
        let graph = script(vec![
            vec![seed_row("concept")],
            vec![vec![claim(
                RULE,
                &t1,
                "attack-pattern",
                "b1",
                "llm-synthesis",
                0.5,
            )]],
            enrichment(&[(RULE, "concept"), (t1.as_str(), "attack-pattern")], &[]),
        ]);
        let n = run(&graph, &req(RULE, 1)).await;
        let calls = graph.calls();
        assert_eq!(calls.len(), 5);
        assert!(
            calls[1]
                .0
                .contains("technique-detection (detecting-logic: $f"),
            "{}",
            calls[1].0
        );
        assert_eq!(node_ids(&n), [(0, RULE), (1, t1.as_str())]);
        assert_eq!(n.edges.len(), 1);
        assert_eq!(ends(&n.edges[0]), (RULE, t1.as_str()));
        assert_eq!(n.nodes[0].entity_type, "concept");
        assert_eq!(
            n.nodes[1].attack_id.as_deref(),
            Some(format!("A-{t1}").as_str())
        );
        assert_eq!(
            n.nodes[1].title.as_deref(),
            Some(format!("title of {t1}").as_str())
        );
        assert!(n.nodes.iter().all(|g| g.live));
        assert_eq!((n.seed.as_str(), n.hops), (RULE, 1));
    }

    #[tokio::test]
    async fn a_group_seed_plans_by_subtype() {
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            empties(7),
            enrichment(&[(G, "intrusion-set")], &[]),
        ]);
        let n = run(&graph, &req(G, 1)).await;
        assert_eq!(node_ids(&n), [(0, G)]);
        let calls = graph.calls();
        assert_eq!(calls.len(), 10);
        let expected = [
            "technique-detection (detecting-logic: $f",
            "revoked-by (revoked: $f",
            "revoked-by (replacement: $f",
            "attributed-to (attributee: $f",
            "attributed-to (actor: $f",
            "uses (user: $f",
            "indicates (indicated: $f",
        ];
        for (call, want) in calls[1..8].iter().zip(expected) {
            assert!(call.0.contains(want), "{want}: {}", call.0);
            assert!(call.1.contains(&GraphValue::from(G)));
        }
    }

    /// The hop-2 reads from three techniques, in plan order, with `rows` giving the
    /// reply of each (read index, technique index).
    fn technique_hop(
        ts: &[String; 3],
        rows: impl Fn(usize, usize, &str) -> Vec<Value>,
    ) -> Vec<Vec<Value>> {
        // claims out, claims in, subtechnique-of out, in, revoked-by out, in,
        // uses in, mitigates in, indicates in.
        (0..9)
            .flat_map(|read| {
                let rows = &rows;
                ts.iter()
                    .enumerate()
                    .map(move |(i, t)| rows(read, i, t.as_str()))
            })
            .collect()
    }

    /// A group seed whose hop 1 uses three techniques, and whose hop 2 offers two
    /// rules claiming them and five other groups using the first.
    fn rules_and_users(max_nodes: usize, reverse: bool) -> (ScriptedReader, NeighborhoodRequest) {
        let ts = [tech(1), tech(2), tech(3)];
        let order = |mut rows: Vec<Value>| {
            if reverse {
                rows.reverse();
            }
            rows
        };
        let mut hop1 = empties(7);
        hop1[5] = order(
            ts.iter()
                .map(|t| rel(G, t, "attack-pattern", true))
                .collect(),
        );
        let hop2 = technique_hop(&ts, |read, i, t| match (read, i) {
            (1, 0) => order(vec![
                claim(t, "rules/a", "concept", "b1", "llm-synthesis", 0.4),
                claim(t, "rules/a", "concept", "b2", "human-assertion", 0.3),
            ]),
            (1, 1) => vec![claim(t, "rules/b", "concept", "b3", "external-tool", 0.9)],
            (6, 0) => order(
                std::iter::once(rel(t, G, "intrusion-set", true))
                    .chain((1..=5).map(|g| {
                        rel(
                            t,
                            &format!("stix/intrusion-set/a{g}"),
                            "intrusion-set",
                            true,
                        )
                    }))
                    .collect(),
            ),
            _ => vec![],
        });
        let admitted = [
            (G, "intrusion-set"),
            (ts[0].as_str(), "attack-pattern"),
            (ts[1].as_str(), "attack-pattern"),
            (ts[2].as_str(), "attack-pattern"),
            ("rules/a", "concept"),
            ("rules/b", "concept"),
        ];
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            hop2,
            enrichment(&admitted, &[]),
        ]);
        let req = NeighborhoodRequest::new(G, Some(2), None, None, Some(max_nodes), None)
            .expect("request");
        (graph, req)
    }

    #[tokio::test]
    async fn hop_two_keeps_rules_over_other_users() {
        let (graph, req) = rules_and_users(6, false);
        let n = run(&graph, &req).await;
        let t = [tech(1), tech(2), tech(3)];
        assert_eq!(
            node_ids(&n),
            [
                (0, G),
                (1, t[0].as_str()),
                (1, t[1].as_str()),
                (1, t[2].as_str()),
                (2, "rules/a"),
                (2, "rules/b"),
            ]
        );
        assert!(n.truncated.nodes);
        assert_eq!(n.truncated.omitted_nodes, 5);
        let rules: Vec<(&str, &str)> = n
            .edges
            .iter()
            .filter(|e| matches!(e, GraphEdge::TechniqueDetection { .. }))
            .map(ends)
            .collect();
        assert_eq!(
            rules,
            [("rules/a", t[0].as_str()), ("rules/b", t[1].as_str())]
        );
        // The seed's uses edges, found from both ends, are listed once each.
        let uses = n
            .edges
            .iter()
            .filter(|e| matches!(e, GraphEdge::Uses { .. }))
            .count();
        assert_eq!(uses, 3);
    }

    #[tokio::test]
    async fn output_ignores_row_order() {
        let (graph, req) = rules_and_users(6, false);
        let a = run(&graph, &req).await;
        let (graph, req) = rules_and_users(6, true);
        let b = run(&graph, &req).await;
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn hop_two_does_not_run_when_hop_one_fills_the_cap() {
        let ts: Vec<String> = (1..=5).map(tech).collect();
        let mut hop1 = empties(7);
        hop1[5] = ts
            .iter()
            .rev()
            .map(|t| rel(G, t, "attack-pattern", true))
            .collect();
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            enrichment(
                &[
                    (G, "intrusion-set"),
                    (ts[0].as_str(), "attack-pattern"),
                    (ts[1].as_str(), "attack-pattern"),
                ],
                &[],
            ),
        ]);
        let req = NeighborhoodRequest::new(G, Some(2), None, None, Some(3), None).expect("req");
        let n = run(&graph, &req).await;
        assert_eq!(graph.calls().len(), 1 + 7 + 3 + 3);
        assert_eq!(
            node_ids(&n),
            [(0, G), (1, ts[0].as_str()), (1, ts[1].as_str())]
        );
        assert!(n.truncated.nodes);
        assert_eq!(n.truncated.omitted_nodes, 3);
        assert_eq!(n.edges.len(), 2);
    }

    #[tokio::test]
    async fn hop_two_skipped_by_an_exact_fill_is_truncated() {
        // Two hop-1 neighbors fill max_nodes=3 exactly: nothing is omitted, but the
        // planned hop 2 never runs, so the reply is still truncated.
        let ts = [tech(1), tech(2)];
        let mut hop1 = empties(7);
        hop1[5] = ts
            .iter()
            .map(|t| rel(G, t, "attack-pattern", true))
            .collect();
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            enrichment(
                &[
                    (G, "intrusion-set"),
                    (ts[0].as_str(), "attack-pattern"),
                    (ts[1].as_str(), "attack-pattern"),
                ],
                &[],
            ),
        ]);
        let req = NeighborhoodRequest::new(G, Some(2), None, None, Some(3), None).expect("req");
        let n = run(&graph, &req).await;
        assert_eq!(graph.calls().len(), 1 + 7 + 3 + 3);
        assert_eq!(n.nodes.len(), 3);
        assert!(n.truncated.nodes);
        assert_eq!(n.truncated.omitted_nodes, 0);

        // The same fill with hops=1 runs every planned hop and is not truncated.
        let mut hop1 = empties(7);
        hop1[5] = ts
            .iter()
            .map(|t| rel(G, t, "attack-pattern", true))
            .collect();
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            enrichment(
                &[
                    (G, "intrusion-set"),
                    (ts[0].as_str(), "attack-pattern"),
                    (ts[1].as_str(), "attack-pattern"),
                ],
                &[],
            ),
        ]);
        let req = NeighborhoodRequest::new(G, Some(1), None, None, Some(3), None).expect("req");
        assert!(!run(&graph, &req).await.truncated.nodes);
    }

    #[tokio::test]
    async fn no_edge_between_two_hop_two_nodes_and_none_dangling() {
        // Hop 1: the seed uses t1 and t2, and t1 is a sub-technique of t2.
        // Hop 2: rules claim t1 and t2; another group uses t1 and is cut by the cap.
        let ts = [tech(1), tech(2), tech(3)];
        let mut hop1 = empties(7);
        hop1[5] = vec![
            rel(G, &ts[0], "attack-pattern", true),
            rel(G, &ts[1], "attack-pattern", true),
        ];
        let two = [ts[0].clone(), ts[1].clone()];
        let hop2: Vec<Vec<Value>> = (0..9)
            .flat_map(|read| {
                two.iter().enumerate().map(move |(i, t)| match (read, i) {
                    (1, 0) => vec![claim(t, "rules/a", "concept", "b1", "llm-synthesis", 0.4)],
                    (1, 1) => vec![claim(t, "rules/b", "concept", "b2", "llm-synthesis", 0.4)],
                    (2, 0) => vec![rel(t, &tech(2), "attack-pattern", true)],
                    (3, 1) => vec![rel(t, &tech(1), "attack-pattern", true)],
                    (6, 0) => vec![
                        rel(t, G, "intrusion-set", true),
                        rel(t, "stix/intrusion-set/z", "intrusion-set", true),
                    ],
                    _ => vec![],
                })
            })
            .collect();
        let admitted = [
            (G, "intrusion-set"),
            (ts[0].as_str(), "attack-pattern"),
            (ts[1].as_str(), "attack-pattern"),
            ("rules/a", "concept"),
            ("rules/b", "concept"),
        ];
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            hop2,
            enrichment(&admitted, &[]),
        ]);
        let req = NeighborhoodRequest::new(G, Some(2), None, None, Some(5), None).expect("req");
        let n = run(&graph, &req).await;
        let ids: Vec<&str> = n.nodes.iter().map(|g| g.concept_id.as_str()).collect();
        for edge in &n.edges {
            let (s, t) = ends(edge);
            assert!(ids.contains(&s) && ids.contains(&t), "dangling {edge:?}");
        }
        assert_eq!(n.truncated.omitted_nodes, 1);
        let kinds: Vec<(String, (&str, &str))> = n
            .edges
            .iter()
            .map(|e| {
                let kind = serde_json::to_value(e).unwrap()["kind"]
                    .as_str()
                    .unwrap()
                    .to_string();
                (kind, ends(e))
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (
                    "technique-detection".to_string(),
                    ("rules/a", ts[0].as_str())
                ),
                (
                    "technique-detection".to_string(),
                    ("rules/b", ts[1].as_str())
                ),
                (
                    "subtechnique-of".to_string(),
                    (ts[0].as_str(), ts[1].as_str())
                ),
                ("uses".to_string(), (G, ts[0].as_str())),
                ("uses".to_string(), (G, ts[1].as_str())),
            ]
        );
    }

    #[tokio::test]
    async fn edge_cap_keeps_nodes() {
        let ts = [tech(1), tech(2), tech(3)];
        let mut hop1 = empties(7);
        hop1[5] = ts
            .iter()
            .map(|t| rel(G, t, "attack-pattern", true))
            .collect();
        let mut admitted = vec![(G, "intrusion-set")];
        admitted.extend(ts.iter().map(|t| (t.as_str(), "attack-pattern")));
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            enrichment(&admitted, &[]),
        ]);
        let req = NeighborhoodRequest::new(G, None, None, None, None, Some(1)).expect("req");
        let n = run(&graph, &req).await;
        assert_eq!(n.nodes.len(), 4);
        assert_eq!(n.edges.len(), 1);
        assert_eq!(ends(&n.edges[0]), (G, ts[0].as_str()));
        assert!(n.truncated.edges && !n.truncated.nodes);
        assert_eq!(n.truncated.omitted_edges, 2);
    }

    #[tokio::test]
    async fn a_claim_keeps_a_dead_technique_but_uses_does_not() {
        let t1 = tech(1);
        let graph = script(vec![
            vec![seed_row("concept")],
            vec![vec![claim(
                RULE,
                &t1,
                "attack-pattern",
                "b1",
                "llm-synthesis",
                0.5,
            )]],
            enrichment(
                &[(RULE, "concept"), (t1.as_str(), "attack-pattern")],
                &[t1.as_str()],
            ),
        ]);
        let n = run(&graph, &req(RULE, 1)).await;
        assert_eq!(n.nodes.len(), 2);
        let dead = &n.nodes[1];
        assert!(!dead.live);
        assert_eq!(
            dead.retired_attack_id.as_deref(),
            Some(format!("R-{t1}").as_str())
        );
        assert_eq!(dead.attack_id, None);

        let uses_dead = |include_retired: bool| {
            let mut hop1 = empties(7);
            hop1[5] = vec![rel(G, &t1, "attack-pattern", false)];
            let mut admitted = vec![(G, "intrusion-set")];
            if include_retired {
                admitted.push((t1.as_str(), "attack-pattern"));
            }
            let graph = script(vec![
                vec![seed_row("intrusion-set")],
                hop1,
                enrichment(&admitted, &[t1.as_str()]),
            ]);
            let req = NeighborhoodRequest::new(G, None, None, Some(include_retired), None, None)
                .expect("req");
            (graph, req)
        };
        let (graph, r) = uses_dead(false);
        let n = run(&graph, &r).await;
        assert_eq!(node_ids(&n), [(0, G)]);
        assert!(n.edges.is_empty() && !n.truncated.nodes);
        let (graph, r) = uses_dead(true);
        let n = run(&graph, &r).await;
        assert_eq!(node_ids(&n), [(0, G), (1, t1.as_str())]);
        assert!(!n.nodes[1].live);
    }

    #[tokio::test]
    async fn a_dead_node_admitted_over_a_claim_keeps_its_uses_edge() {
        // The group seed claims the revoked t1 and uses it: the claim admits t1, and
        // the uses edge between the two admitted nodes is returned.
        let t1 = tech(1);
        let mut hop1 = empties(7);
        hop1[0] = vec![claim(G, &t1, "attack-pattern", "b1", "llm-synthesis", 0.5)];
        hop1[5] = vec![rel(G, &t1, "attack-pattern", false)];
        let graph = script(vec![
            vec![seed_row("intrusion-set")],
            hop1,
            enrichment(
                &[(G, "intrusion-set"), (t1.as_str(), "attack-pattern")],
                &[t1.as_str()],
            ),
        ]);
        let n = run(&graph, &req(G, 1)).await;
        assert_eq!(node_ids(&n), [(0, G), (1, t1.as_str())]);
        assert!(!n.nodes[1].live);
        assert_eq!(n.edges.len(), 2);
        assert!(matches!(&n.edges[0], GraphEdge::TechniqueDetection { .. }));
        assert!(matches!(&n.edges[1], GraphEdge::Uses { source, target }
            if source == G && *target == t1));
    }

    /// A technique seed's nine hop-1 reads, with `revoked_by` the replies of the
    /// outgoing and incoming `revoked-by` reads.
    fn technique_seed_hop(revoked_by: [Vec<Value>; 2]) -> Vec<Vec<Value>> {
        let mut hop = empties(9);
        let [out, incoming] = revoked_by;
        hop[4] = out;
        hop[5] = incoming;
        hop
    }

    #[tokio::test]
    async fn revoked_by_reaches_forward_not_back() {
        let (live, old) = (tech(1), tech(0));
        let back = |include_retired: bool| {
            let mut admitted = vec![(live.as_str(), "attack-pattern")];
            if include_retired {
                admitted.push((old.as_str(), "attack-pattern"));
            }
            let graph = script(vec![
                vec![seed_row("attack-pattern")],
                technique_seed_hop([vec![], vec![rel(&live, &old, "attack-pattern", false)]]),
                enrichment(&admitted, &[old.as_str()]),
            ]);
            let req =
                NeighborhoodRequest::new(&live, None, None, Some(include_retired), None, None)
                    .expect("req");
            (graph, req)
        };
        let (graph, r) = back(false);
        let n = run(&graph, &r).await;
        assert_eq!(node_ids(&n), [(0, live.as_str())]);
        let (graph, r) = back(true);
        let n = run(&graph, &r).await;
        assert_eq!(node_ids(&n), [(0, live.as_str()), (1, old.as_str())]);
        assert_eq!(ends(&n.edges[0]), (old.as_str(), live.as_str()));

        let graph = script(vec![
            vec![seed_row("attack-pattern")],
            technique_seed_hop([vec![rel(&old, &live, "attack-pattern", true)], vec![]]),
            enrichment(
                &[
                    (old.as_str(), "attack-pattern"),
                    (live.as_str(), "attack-pattern"),
                ],
                &[old.as_str()],
            ),
        ]);
        let n = run(&graph, &req(&old, 1)).await;
        assert_eq!(node_ids(&n), [(0, old.as_str()), (1, live.as_str())]);
        assert!(!n.nodes[0].live && n.nodes[1].live);
        assert!(
            matches!(&n.edges[0], GraphEdge::RevokedBy { source, target }
            if *source == old && *target == live)
        );
    }

    #[tokio::test]
    async fn a_dead_claimed_technique_reaches_its_replacement_at_hop_2() {
        // rule —claim→ revoked t1 (hop 1) —revoked-by→ live t2 (hop 2), with
        // `include_retired` off: the claim admits t1, and t1 is expanded.
        let (t1, t2) = (tech(1), tech(2));
        let mut hop2 = technique_seed_hop([vec![rel(&t1, &t2, "attack-pattern", true)], vec![]]);
        hop2[1] = vec![claim(&t1, RULE, "concept", "b1", "llm-synthesis", 0.5)];
        let graph = script(vec![
            vec![seed_row("concept")],
            vec![vec![claim(
                RULE,
                &t1,
                "attack-pattern",
                "b1",
                "llm-synthesis",
                0.5,
            )]],
            hop2,
            enrichment(
                &[
                    (RULE, "concept"),
                    (t1.as_str(), "attack-pattern"),
                    (t2.as_str(), "attack-pattern"),
                ],
                &[t1.as_str()],
            ),
        ]);
        let n = run(&graph, &req(RULE, 2)).await;
        assert_eq!(
            node_ids(&n),
            [(0, RULE), (1, t1.as_str()), (2, t2.as_str())]
        );
        assert!(!n.nodes[1].live && n.nodes[2].live);
        assert_eq!(n.edges.len(), 2, "{:?}", n.edges);
        assert!(matches!(
            &n.edges[0],
            GraphEdge::TechniqueDetection { claim_count: 1, .. }
        ));
        assert!(
            matches!(&n.edges[1], GraphEdge::RevokedBy { source, target }
            if *source == t1 && *target == t2)
        );
        assert!(!n.truncated.nodes && !n.truncated.edges);
    }

    #[tokio::test]
    async fn claims_group_per_pair() {
        let t1 = tech(1);
        let graph = script(vec![
            vec![seed_row("concept")],
            vec![vec![
                claim(RULE, &t1, "attack-pattern", "b1", "llm-synthesis", 0.9),
                claim(RULE, &t1, "attack-pattern", "b2", "human-assertion", 0.5),
                claim(RULE, &t1, "attack-pattern", "b2", "human-assertion", 0.5),
            ]],
            enrichment(&[(RULE, "concept"), (t1.as_str(), "attack-pattern")], &[]),
        ]);
        let n = run(&graph, &req(RULE, 1)).await;
        assert_eq!(n.edges.len(), 1);
        match &n.edges[0] {
            GraphEdge::TechniqueDetection {
                claim_count,
                human_verified,
                strongest,
                ..
            } => {
                assert_eq!(*claim_count, 2);
                assert!(*human_verified);
                assert_eq!(strongest.belief_id, "b2");
                assert_eq!(strongest.entrenchment, Tier::UserStated);
                assert_eq!(strongest.confidence, Some(0.5));
            }
            other => panic!("not a claim edge: {other:?}"),
        }
        let wire = serde_json::to_value(&n.edges[0]).unwrap();
        assert_eq!(wire["kind"], "technique-detection");
        assert_eq!(wire["strongest"]["entrenchment"], "user-stated");
    }

    #[test]
    fn every_typed_edge_kind_reads_a_known_relation() {
        use crate::detect::{EdgeKind, Hops};
        for kind in EdgeKind::ALL {
            let shape = relation_shape(kind.relation());
            assert_eq!(
                shape.is_some(),
                kind != EdgeKind::TechniqueDetection,
                "{kind:?}"
            );
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
        assert_eq!(serde_json::to_value(Hops::Two).unwrap(), 2);
        assert!(serde_json::from_value::<Hops>(json!(3)).is_err());
    }

    #[test]
    fn tool_derived_is_not_human_verified() {
        assert!(!is_human_verified(Tier::Llm));
        assert!(!is_human_verified(Tier::ToolDerived));
        assert!(is_human_verified(Tier::UserStated));
    }

    #[tokio::test]
    async fn walk_never_fetches_cyber_attributes_on_claim_neighbors() {
        let t1 = tech(1);
        let mut hop = empties(9);
        hop[1] = vec![claim(&t1, RULE, "concept", "b1", "llm-synthesis", 0.5)];
        let graph = script(vec![
            vec![seed_row("attack-pattern")],
            hop,
            enrichment(&[(t1.as_str(), "attack-pattern"), (RULE, "concept")], &[]),
        ]);
        let n = run(&graph, &req(&t1, 1)).await;
        assert_eq!(node_ids(&n), [(0, t1.as_str()), (1, RULE)]);
        let calls = graph.calls();
        let claim_reads: Vec<&String> = calls
            .iter()
            .map(|c| &c.0)
            .filter(|q| q.contains("technique-detection"))
            .collect();
        assert_eq!(claim_reads.len(), 2);
        for q in claim_reads {
            for attr in ["attack-id", "revoked", "deprecated"] {
                assert!(!q.contains(attr), "{attr} in {q}");
            }
        }
        // The cyber enrichment binds only the technique.
        let cyber: Vec<&(String, Vec<GraphValue>)> =
            calls.iter().filter(|c| c.0.contains("attack-id")).collect();
        assert_eq!(cyber.len(), 1);
        assert_eq!(cyber[0].1, [GraphValue::from(t1.as_str())]);
        assert!(n.nodes.iter().all(|g: &GraphNode| g.live));
    }

    #[tokio::test]
    async fn unknown_seed_is_not_found() {
        let graph = ScriptedReader::new(vec![vec![]]);
        let err = neighborhood(&graph, &actor(), &point(), &req("nope", 1))
            .await
            .expect_err("not found");
        match err {
            DetectError::NotFound { resource, id, .. } => {
                assert_eq!((resource.as_str(), id.as_str()), ("concept", "nope"));
            }
            other => panic!("not NotFound: {other}"),
        }
    }
}
