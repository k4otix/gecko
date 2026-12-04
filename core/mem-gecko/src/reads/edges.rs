//! The domain edges on a belief card: relations other extensions define that the
//! belief plays a role in.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use gecko_extension_api::is_schema_label;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{IdParams, ReadScope, Result, per_id};
use crate::tql::visible_to_actor;
use crate::writer::required_str;

/// One relation instance the belief plays a role in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
///
/// Edges are found from the belief's relation instances, never by naming a relation
/// type, so an abstract relation, or a role only a subtype plays, cannot fail the read.
pub(crate) async fn domain_edges(scope: &ReadScope<'_>, id: &str) -> Result<Vec<DomainEdge>> {
    let ids = [id.to_string()];
    let mut found = domain_edges_many(scope, &ids).await?;
    Ok(found.remove(id).unwrap_or_default())
}

/// The domain edges of each belief in `ids`, keyed by id. The beliefs' relation
/// instances are read in one query and the schema reads once for the batch, so a
/// belief with no domain edge costs no query of its own.
pub(crate) async fn domain_edges_many(
    scope: &ReadScope<'_>,
    ids: &[String],
) -> Result<HashMap<String, Vec<DomainEdge>>> {
    let mut by_belief = instances(scope, ids).await?;
    let mut cache = EdgeCache::default();
    let mut out = HashMap::new();
    for id in ids {
        let found = by_belief.remove(id).unwrap_or_default();
        out.insert(id.clone(), edges_with(scope, id, found, &mut cache).await?);
    }
    Ok(out)
}

/// The schema reads every edge lookup of one view shares, each made at most once.
#[derive(Default)]
struct EdgeCache {
    owns: Option<HashMap<String, HashSet<String>>>,
    memory_types: Option<HashSet<String>>,
}

/// The domain edges of belief `id` from its relation `instances`.
async fn edges_with(
    scope: &ReadScope<'_>,
    id: &str,
    instances: BTreeMap<(String, String), Instance>,
    cache: &mut EdgeCache,
) -> Result<Vec<DomainEdge>> {
    // A hint with a label that is not a TypeQL identifier never enters a query; it is
    // skipped, so one bad declaration cannot stop every card from opening.
    let hints: Vec<&KeyHint> = scope
        .key_hints
        .iter()
        .filter(|h| {
            let valid = [&h.relation, &h.role, &h.key]
                .iter()
                .all(|l| is_schema_label(l));
            if !valid {
                tracing::warn!(hint = ?h, "skipping a domain-edge key hint with an invalid label");
            }
            valid
        })
        .collect();
    if instances.is_empty() {
        return Ok(Vec::new());
    }
    // Per (relation, belief role, player role, player type): the visible players'
    // identifying fields, by instance.
    let kinds: BTreeSet<(String, String, String, String)> = instances
        .values()
        .flat_map(|i| {
            i.counts.keys().map(|(role, ty)| {
                (
                    i.relation.clone(),
                    i.belief_role.clone(),
                    role.clone(),
                    ty.clone(),
                )
            })
        })
        .collect();
    let owns = match cache.owns {
        Some(ref owns) => owns,
        None => &*cache.owns.insert(ownership(scope).await?),
    };
    // Keyed by (belief role, player role, player type), then instance iid.
    let mut players: HashMap<(String, String, String), BTreeMap<String, Vec<DomainEdgePlayer>>> =
        HashMap::new();
    for (relation, belief_role, role, ty) in &kinds {
        let found = kind_players(
            scope,
            id,
            &hints,
            (relation, belief_role, role, ty),
            owns.get(ty),
            &mut cache.memory_types,
        )
        .await?;
        let entry = players
            .entry((belief_role.clone(), role.clone(), ty.clone()))
            .or_default();
        for (rel, list) in found {
            entry.entry(rel).or_default().extend(list);
        }
    }

    let mut out = Vec::new();
    'edge: for ((rel, _), instance) in instances {
        let mut by_role: BTreeMap<String, Vec<DomainEdgePlayer>> = BTreeMap::new();
        for ((role, ty), count) in instance.counts {
            let seen = players
                .get(&(instance.belief_role.clone(), role.clone(), ty.clone()))
                .and_then(|m| m.get(&rel))
                .cloned()
                .unwrap_or_default();
            if seen.len() < count {
                // A player was hidden from the actor.
                continue 'edge;
            }
            by_role.entry(role).or_default().extend(seen);
        }
        for list in by_role.values_mut() {
            list.sort_by_key(|p| {
                (
                    p.type_label.clone(),
                    serde_json::to_string(&p.fields).unwrap_or_default(),
                )
            });
        }
        out.push(DomainEdge {
            relation: instance.relation,
            belief_role: instance.belief_role,
            attrs: instance.attrs,
            players: by_role,
        });
    }
    out.sort_by_key(|e| {
        (
            e.relation.clone(),
            e.belief_role.clone(),
            serde_json::to_string(&e.players).unwrap_or_default(),
            serde_json::to_string(&e.attrs).unwrap_or_default(),
        )
    });
    Ok(out)
}

/// One relation instance the belief plays a role in.
struct Instance {
    relation: String,
    belief_role: String,
    attrs: BTreeMap<String, Value>,
    /// How many other players of each `(role, type)` it has.
    counts: BTreeMap<(String, String), usize>,
}

/// Each belief's relation instances outside mem and the cut leftovers, by iid and the
/// role the belief plays, every label checked; one query for all of `ids`.
async fn instances(
    scope: &ReadScope<'_>,
    ids: &[String],
) -> Result<HashMap<String, BTreeMap<(String, String), Instance>>> {
    let docs = per_id(
        scope,
        ids,
        IdParams::new(),
        "match $b isa belief, has concept-id $bid; $bid == $id;
               $rel links ($brole: $b); $rel isa! $rt;
               $rel links ($role: $p); $p isa! $pt;
               let $rtl = label($rt); let $brl = label($brole);
               let $rl = label($role); let $ptl = label($pt);
         fetch { \"id\": $bid, \"rel\": iid($rel), \"b\": iid($b), \"p\": iid($p),
                 \"rt\": $rtl, \"br\": $brl, \"role\": $rl, \"type\": $ptl,
                 \"attrs\": { $rel.* } };",
    )
    .await?;
    docs.into_iter()
        .map(|(id, docs)| Ok((id, instance_rows(&docs)?)))
        .collect()
}

/// One belief's instance rows, grouped by instance and the role the belief plays.
fn instance_rows(docs: &[Value]) -> Result<BTreeMap<(String, String), Instance>> {
    let mut out: BTreeMap<(String, String), Instance> = BTreeMap::new();
    for d in docs {
        let relation = required_str(d, "rt")?;
        if MEM_RELATIONS.contains(&relation) || CUT_RELATIONS.contains(&relation.as_str()) {
            continue;
        }
        let belief_role = short_role(&required_str(d, "br")?);
        let role = short_role(&required_str(d, "role")?);
        let ty = required_str(d, "type")?;
        if ![&relation, &belief_role, &role, &ty]
            .iter()
            .all(|l| is_schema_label(l))
        {
            continue;
        }
        // A belief playing two roles in one instance is one edge per role, so each
        // role's players are counted against that role's own read.
        let instance = out
            .entry((required_str(d, "rel")?, belief_role.clone()))
            .or_insert_with(|| Instance {
                relation,
                belief_role,
                attrs: d
                    .get("attrs")
                    .and_then(Value::as_object)
                    .map(|a| a.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                    .unwrap_or_default(),
                counts: BTreeMap::new(),
            });
        if !is_self(d) {
            *instance.counts.entry((role, ty)).or_default() += 1;
        }
    }
    // Both links of the pattern can bind the belief's own edge, so a relation whose
    // only player is the belief still has a row, and is kept with no other players.
    Ok(out)
}

/// Whether a row's player is the belief itself.
fn is_self(d: &Value) -> bool {
    d.get("p").is_some() && d.get("p") == d.get("b")
}

/// `rel:role` → `role`.
fn short_role(scoped: &str) -> String {
    scoped.rsplit(':').next().unwrap_or(scoped).to_string()
}

/// Every type's owned attribute labels, read once per view. Asking what one type owns
/// fails type inference (`INF6`) when it owns nothing, instead of answering none.
async fn ownership(scope: &ReadScope<'_>) -> Result<HashMap<String, HashSet<String>>> {
    let docs = scope
        .graph
        .read(
            "match $t owns $a; let $tl = label($t); let $al = label($a);
             fetch { \"t\": $tl, \"a\": $al };",
            &[],
            &[],
        )
        .await?;
    let mut out: HashMap<String, HashSet<String>> = HashMap::new();
    for d in docs {
        out.entry(required_str(&d, "t")?)
            .or_default()
            .insert(required_str(&d, "a")?);
    }
    Ok(out)
}

/// The visible players of one `(relation, belief role, role, type)`, by instance iid,
/// with the identifying fields their type owns. Each field is fetched as a list, so a
/// multi-valued attribute is read whole; one value is shown bare.
async fn kind_players(
    scope: &ReadScope<'_>,
    id: &str,
    hints: &[&KeyHint],
    (relation, belief_role, role, ty): (&String, &String, &String, &String),
    owned: Option<&HashSet<String>>,
    memory_types: &mut Option<HashSet<String>>,
) -> Result<BTreeMap<String, Vec<DomainEdgePlayer>>> {
    let mut fields: Vec<&str> = COMPACT_FIELDS.to_vec();
    for h in hints {
        if h.relation == *relation && h.role == *role {
            fields.push(&h.key);
        }
    }
    fields.retain(|f| owned.is_some_and(|o| o.contains(*f)));
    fields.sort();
    fields.dedup();
    let visibility = if memory_type(scope, ty, memory_types).await? {
        visible_to_actor("$p", "dp")
    } else {
        String::new()
    };
    let fetched: String = fields
        .iter()
        .map(|f| format!(", \"{f}\": [ $p.{f} ]"))
        .collect();
    let mut p = scope.params();
    p.s("id", id.to_string());
    let (q, v, r) = p.read(&format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               $rel isa! {relation}, links ({belief_role}: $b);
               $rel links ({role}: $p); $p isa! {ty};
               {visibility}
         fetch {{ \"rel\": iid($rel), \"b\": iid($b), \"p\": iid($p){fetched} }};"
    ));
    let mut out: BTreeMap<String, Vec<DomainEdgePlayer>> = BTreeMap::new();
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
                    let values = d.get(*f).and_then(Value::as_array)?;
                    match values.as_slice() {
                        [] => None,
                        [one] => Some((f.to_string(), one.clone())),
                        many => Some((f.to_string(), Value::Array(many.to_vec()))),
                    }
                })
                .collect(),
        };
        out.entry(required_str(d, "rel")?).or_default().push(player);
    }
    Ok(out)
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
