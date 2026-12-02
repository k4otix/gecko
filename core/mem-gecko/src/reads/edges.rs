//! The domain edges on a belief card: relations other extensions define that the
//! belief plays a role in.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use gecko_extension_api::{EpistemicError, is_schema_label};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ReadScope, Result};
use crate::tql::visible_to_actor;
use crate::writer::required_str;

/// One relation instance the belief plays a role in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainEdge {
    pub relation: String,
    /// The role the belief plays.
    pub belief_role: String,
    /// Every attribute the relation owns.
    pub attrs: BTreeMap<String, serde_json::Value>,
    /// The other players, by role.
    pub players: BTreeMap<String, Vec<DomainEdgePlayer>>,
}

/// One other player of a domain edge, by its identifying fields only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainEdgePlayer {
    pub type_label: String,
    pub fields: BTreeMap<String, serde_json::Value>,
}

/// The declared key attribute of the players of one role of a domain-edge relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHint {
    pub relation: String,
    pub role: String,
    pub key: String,
}

/// Relations the cuts removed that older databases keep as inert leftovers.
const CUT_RELATIONS: &[&str] = &[
    "scoped",
    "population-member",
    "divergence-precedence",
    "consolidation-step",
    "goal-hierarchy",
    "execution",
    "tool-invocation",
    "contextualizes",
    "evidence",
    "justification",
    "support",
    "attack",
    "sighting-of",
];

/// The identifying fields shown for every player whose type owns them.
const COMPACT_FIELDS: [&str; 3] = ["concept-id", "title", "retired-at"];

/// Mem's own relations, which are never domain edges.
static MEM_RELATIONS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    use gecko_extension_api::GeckoExtension;
    crate::belief_edge::relation_labels(crate::MemGecko::new().schema(), &[])
        .into_iter()
        .collect()
});

/// The domain edges of belief `id`: each instance of a relation outside mem that the
/// belief plays a role in, with the relation's attributes and its other players'
/// identifying fields. An edge with a hidden memory-item player is left out whole.
pub(crate) async fn domain_edges(scope: &ReadScope<'_>, id: &str) -> Result<Vec<DomainEdge>> {
    for h in scope.key_hints {
        for label in [&h.relation, &h.role, &h.key] {
            if !is_schema_label(label) {
                return Err(EpistemicError::InvalidInput(format!(
                    "a key hint names an invalid schema label {label:?}"
                )));
            }
        }
    }
    let mut out = Vec::new();
    let mut owns: HashMap<String, HashSet<String>> = HashMap::new();
    let mut is_memory: Option<HashSet<String>> = None;
    for (relation, belief_role) in edge_relations(scope).await? {
        out.extend(
            relation_edges(
                scope,
                id,
                &relation,
                &belief_role,
                &mut owns,
                &mut is_memory,
            )
            .await?,
        );
    }
    out.sort_by(|a, b| {
        (
            &a.relation,
            serde_json::to_string(&a.players).unwrap_or_default(),
        )
            .cmp(&(
                &b.relation,
                serde_json::to_string(&b.players).unwrap_or_default(),
            ))
    });
    Ok(out)
}

/// `(relation, role)` for each role a belief plays in a relation outside mem and the
/// cut leftovers, every label checked.
async fn edge_relations(scope: &ReadScope<'_>) -> Result<Vec<(String, String)>> {
    let docs = scope
        .graph
        .read(
            "match $t label belief; $t plays $r; $rel relates $r;
                   let $rl = label($r); let $reln = label($rel);
             fetch { \"role\": $rl, \"rel\": $reln };",
            &[],
            &[],
        )
        .await?;
    let mut out = Vec::new();
    for d in docs {
        let relation = required_str(&d, "rel")?;
        let role = short_role(&required_str(&d, "role")?);
        if MEM_RELATIONS.contains(&relation) || CUT_RELATIONS.contains(&relation.as_str()) {
            continue;
        }
        if is_schema_label(&relation) && is_schema_label(&role) {
            out.push((relation, role));
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// One relation instance: its attributes, and how many players of each
/// `(role, type)` it has.
type Instance = (BTreeMap<String, Value>, BTreeMap<(String, String), usize>);

/// Whether a row's player is the belief itself.
fn is_self(d: &Value) -> bool {
    d.get("p").is_some() && d.get("p") == d.get("b")
}

/// `rel:role` → `role`.
fn short_role(scoped: &str) -> String {
    scoped.rsplit(':').next().unwrap_or(scoped).to_string()
}

/// One relation's edges on belief `id`, where the belief plays `belief_role`.
async fn relation_edges(
    scope: &ReadScope<'_>,
    id: &str,
    relation: &str,
    belief_role: &str,
    owns: &mut HashMap<String, HashSet<String>>,
    is_memory: &mut Option<HashSet<String>>,
) -> Result<Vec<DomainEdge>> {
    let head = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               $rel isa! {relation}, links ({belief_role}: $b);"
    );
    let mut p = scope.params();
    p.s("id", id.to_string());
    let (q, v, r) = p.read(&format!(
        "{head}
               $rel links ($role: $p); $p isa! $pt;
               let $rl = label($role); let $ptl = label($pt);
         fetch {{ \"rel\": iid($rel), \"b\": iid($b), \"p\": iid($p), \"role\": $rl,
                  \"type\": $ptl, \"attrs\": {{ $rel.* }} }};"
    ));
    let docs = scope.graph.read(&q, &v, &r).await?;

    // Per relation instance: its attributes, and how many players of each
    // (role, type) it has.
    let mut edges: BTreeMap<String, Instance> = BTreeMap::new();
    for d in docs.iter().filter(|d| !is_self(d)) {
        let entry = edges.entry(required_str(d, "rel")?).or_default();
        if let Some(attrs) = d.get("attrs").and_then(Value::as_object) {
            entry.0 = attrs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        }
        let role = short_role(&required_str(d, "role")?);
        let ty = required_str(d, "type")?;
        *entry.1.entry((role, ty)).or_default() += 1;
    }
    let kinds: BTreeSet<(String, String)> = edges
        .values()
        .flat_map(|(_, k)| k.keys().cloned())
        .collect();

    // Per (role, type): the visible players' identifying fields, by instance.
    let mut players: HashMap<(String, String), BTreeMap<String, Vec<DomainEdgePlayer>>> =
        HashMap::new();
    for (role, ty) in &kinds {
        if !is_schema_label(role) || !is_schema_label(ty) {
            continue;
        }
        let owned = type_owns(scope, ty, owns).await?;
        let mut fields: Vec<&str> = COMPACT_FIELDS.to_vec();
        for h in scope.key_hints {
            if h.relation == relation && h.role == *role {
                fields.push(&h.key);
            }
        }
        fields.retain(|f| owned.contains(*f));
        fields.sort();
        fields.dedup();
        let visibility = if memory_type(scope, ty, is_memory).await? {
            visible_to_actor("$p", "dp")
        } else {
            String::new()
        };
        let fetched: String = fields
            .iter()
            .map(|f| format!(", \"{f}\": $p.{f}"))
            .collect();
        let mut p = scope.params();
        p.s("id", id.to_string());
        let (q, v, r) = p.read(&format!(
            "{head}
                   $rel links ({role}: $p); $p isa! {ty};
                   {visibility}
             fetch {{ \"rel\": iid($rel), \"b\": iid($b), \"p\": iid($p){fetched} }};"
        ));
        for d in scope
            .graph
            .read(&q, &v, &r)
            .await?
            .iter()
            .filter(|d| !is_self(d))
        {
            let player = DomainEdgePlayer {
                type_label: ty.clone(),
                fields: fields
                    .iter()
                    .filter_map(|f| {
                        d.get(*f)
                            .filter(|v| !v.is_null())
                            .map(|v| (f.to_string(), v.clone()))
                    })
                    .collect(),
            };
            players
                .entry((role.clone(), ty.clone()))
                .or_default()
                .entry(required_str(d, "rel")?)
                .or_default()
                .push(player);
        }
    }

    let mut out = Vec::new();
    'edge: for (rel, (attrs, counts)) in edges {
        let mut by_role: BTreeMap<String, Vec<DomainEdgePlayer>> = BTreeMap::new();
        for ((role, ty), count) in counts {
            let seen = players
                .get(&(role.clone(), ty.clone()))
                .and_then(|m| m.get(&rel))
                .cloned()
                .unwrap_or_default();
            if seen.len() < count {
                // A player was hidden from the actor, or its labels were unsafe.
                continue 'edge;
            }
            by_role.entry(role).or_default().extend(seen);
        }
        for list in by_role.values_mut() {
            list.sort_by(|a, b| {
                (
                    &a.type_label,
                    serde_json::to_string(&a.fields).unwrap_or_default(),
                )
                    .cmp(&(
                        &b.type_label,
                        serde_json::to_string(&b.fields).unwrap_or_default(),
                    ))
            });
        }
        out.push(DomainEdge {
            relation: relation.to_string(),
            belief_role: belief_role.to_string(),
            attrs,
            players: by_role,
        });
    }
    Ok(out)
}

/// The attribute labels type `ty` owns, cached per view.
async fn type_owns<'m>(
    scope: &ReadScope<'_>,
    ty: &str,
    cache: &'m mut HashMap<String, HashSet<String>>,
) -> Result<&'m HashSet<String>> {
    if !cache.contains_key(ty) {
        let docs = scope
            .graph
            .read(
                &format!(
                    "match $t label {ty}; $t owns $a; let $al = label($a); fetch {{ \"a\": $al }};"
                ),
                &[],
                &[],
            )
            .await?;
        let owned = docs
            .iter()
            .map(|d| required_str(d, "a"))
            .collect::<Result<HashSet<_>>>()?;
        cache.insert(ty.to_string(), owned);
    }
    Ok(&cache[ty])
}

/// Whether `ty` is a memory item, whose players go through the visibility rule. The
/// subtypes are read once per view: asking whether an unrelated type is a subtype
/// fails type inference (`INF6`) instead of answering no.
async fn memory_type(
    scope: &ReadScope<'_>,
    ty: &str,
    cache: &mut Option<HashSet<String>>,
) -> Result<bool> {
    if cache.is_none() {
        let docs = scope
            .graph
            .read(
                "match $m label memory-item; $t sub $m; let $l = label($t); fetch { \"l\": $l };",
                &[],
                &[],
            )
            .await?;
        *cache = Some(
            docs.iter()
                .map(|d| required_str(d, "l"))
                .collect::<Result<HashSet<_>>>()?,
        );
    }
    Ok(cache.as_ref().is_some_and(|types| types.contains(ty)))
}
