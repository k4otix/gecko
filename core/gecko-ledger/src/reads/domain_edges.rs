//! The domain edges of a belief: the relations of extensions it plays a role in, read from
//! the database whether or not the extension is loaded.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use gecko_extension_api::{MemId, is_schema_label};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ReadScope;
use crate::tql::reads::domain_edges::{
    Players, instances_read, memory_types_read, owned_attributes_read, players_read,
};
use crate::{Result, row, schema};

/// One relation instance the belief plays a role in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DomainEdge {
    pub relation: String,
    /// The role the belief plays.
    pub belief_role: String,
    /// Every attribute the relation owns.
    pub attrs: BTreeMap<String, Value>,
    /// The other players, by role.
    pub players: BTreeMap<String, Vec<DomainEdgePlayer>>,
}

/// One other player of a domain edge, by its identifying fields only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DomainEdgePlayer {
    pub type_label: String,
    pub fields: BTreeMap<String, Value>,
}

/// The declared key attribute of the players of one role of a domain-edge relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHint {
    pub relation: String,
    pub role: String,
    pub key: String,
}

/// The identifying fields shown for every player whose type owns them.
const COMPACT_FIELDS: [&str; 3] = ["concept-id", "title", "retired-at"];

/// The domain edges of belief `id`, each with the relation's attributes and its other
/// players' identifying fields. An edge that links an item hidden from the reader is left
/// out whole.
pub(crate) async fn domain_edges(scope: &ReadScope<'_>, id: &MemId) -> Result<Vec<DomainEdge>> {
    let mut found = domain_edges_many(scope, std::slice::from_ref(id)).await?;
    Ok(found.remove(id).unwrap_or_default())
}

/// The domain edges of each of the beliefs `ids`. Their relation instances are read in one
/// query and the schema once, so a belief with no domain edge costs no query of its own.
///
/// Edges are found from the belief's relation instances, never by naming a relation type, so
/// an abstract relation, or a role only a subtype plays, cannot fail the read.
pub(crate) async fn domain_edges_many(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<HashMap<MemId, Vec<DomainEdge>>> {
    let docs = instances_read(ids).run(scope.snapshot).await?;
    let mut by_belief: HashMap<MemId, Instances> = HashMap::new();
    for doc in &docs {
        let id = MemId::from(row::string(doc, "id")?);
        add_player(by_belief.entry(id).or_default(), doc)?;
    }
    by_belief.retain(|_, instances| !instances.is_empty());
    if by_belief.is_empty() {
        return Ok(HashMap::new());
    }
    let types = Types::read(scope).await?;
    let mut edges = HashMap::new();
    for (id, instances) in by_belief {
        let found = edges_of(scope, &id, instances, &types).await?;
        edges.insert(id, found);
    }
    Ok(edges)
}

/// What the schema says of the types that domain edges link.
struct Types {
    owned: HashMap<String, HashSet<String>>,
    memory_items: HashSet<String>,
}

impl Types {
    async fn read(scope: &ReadScope<'_>) -> Result<Self> {
        let mut owned: HashMap<String, HashSet<String>> = HashMap::new();
        for doc in owned_attributes_read().run(scope.snapshot).await? {
            owned
                .entry(row::string(&doc, "type")?.to_owned())
                .or_default()
                .insert(row::string(&doc, "attribute")?.to_owned());
        }
        let memory_items = memory_types_read()
            .run(scope.snapshot)
            .await?
            .iter()
            .map(|doc| row::string(doc, "type").map(str::to_owned))
            .collect::<Result<_>>()?;
        Ok(Self {
            owned,
            memory_items,
        })
    }

    fn owns(&self, ty: &str, attribute: &str) -> bool {
        self.owned
            .get(ty)
            .is_some_and(|owned| owned.contains(attribute))
    }
}

/// A belief's relation instances, by iid and the role the belief plays: a belief in two
/// roles of one instance has one edge per role.
type Instances = BTreeMap<(String, String), Instance>;

struct Instance {
    relation: String,
    belief_role: String,
    attrs: BTreeMap<String, Value>,
    /// How many other players of each `(role, type)` it has.
    counts: BTreeMap<(String, String), usize>,
}

/// Adds the player of one document of [`instances_read`] to its instance, unless the
/// relation is the ledger's own or a label could not be named in a query.
///
/// Both links of that query can bind the belief's own role, so a relation whose only player
/// is the belief has a document too, and is kept with no other players.
fn add_player(instances: &mut Instances, doc: &Value) -> Result<()> {
    let relation = row::string(doc, "relation")?;
    let belief_role = short_role(row::string(doc, "belief_role")?);
    let role = short_role(row::string(doc, "role")?);
    let ty = row::string(doc, "type")?;
    if schema::is_own_relation(relation)
        || ![relation, belief_role, role, ty]
            .into_iter()
            .all(is_schema_label)
    {
        return Ok(());
    }
    let instance = instances
        .entry((row::string(doc, "rel")?.to_owned(), belief_role.to_owned()))
        .or_insert_with(|| Instance {
            relation: relation.to_owned(),
            belief_role: belief_role.to_owned(),
            attrs: doc
                .get("attrs")
                .and_then(Value::as_object)
                .map(|attrs| attrs.clone().into_iter().collect())
                .unwrap_or_default(),
            counts: BTreeMap::new(),
        });
    if !is_self(doc)? {
        *instance
            .counts
            .entry((role.to_owned(), ty.to_owned()))
            .or_default() += 1;
    }
    Ok(())
}

/// `relation:role` to `role`.
fn short_role(scoped: &str) -> &str {
    scoped.rsplit(':').next().unwrap_or(scoped)
}

/// Whether the player of `doc` is the belief itself.
fn is_self(doc: &Value) -> Result<bool> {
    Ok(row::string(doc, "player")? == row::string(doc, "belief")?)
}

/// The kinds of player to read: relation, belief role, player role and player type.
type PlayerKind = (String, String, String, String);

/// The edges of belief `id` that hide nothing from the reader, from its `instances`.
async fn edges_of(
    scope: &ReadScope<'_>,
    id: &MemId,
    instances: Instances,
    types: &Types,
) -> Result<Vec<DomainEdge>> {
    let kinds: BTreeSet<PlayerKind> = instances
        .values()
        .flat_map(|instance| {
            instance.counts.keys().map(|(role, ty)| {
                (
                    instance.relation.clone(),
                    instance.belief_role.clone(),
                    role.clone(),
                    ty.clone(),
                )
            })
        })
        .collect();
    let mut players = HashMap::new();
    for kind in kinds {
        let found = visible_players(scope, id, &kind, types).await?;
        players.insert(kind, found);
    }

    let mut edges = Vec::new();
    'edge: for ((rel, _), instance) in instances {
        let mut by_role: BTreeMap<String, Vec<DomainEdgePlayer>> = BTreeMap::new();
        for ((role, ty), count) in instance.counts {
            let kind = (
                instance.relation.clone(),
                instance.belief_role.clone(),
                role.clone(),
                ty,
            );
            let seen = players
                .get_mut(&kind)
                .and_then(|by_instance| by_instance.remove(&rel))
                .unwrap_or_default();
            if seen.len() < count {
                // A player is hidden from the reader.
                continue 'edge;
            }
            by_role.entry(role).or_default().extend(seen);
        }
        for list in by_role.values_mut() {
            list.sort_by_cached_key(|p| (p.type_label.clone(), text(&p.fields)));
        }
        edges.push(DomainEdge {
            relation: instance.relation,
            belief_role: instance.belief_role,
            attrs: instance.attrs,
            players: by_role,
        });
    }
    edges.sort_by_cached_key(|e| {
        (
            e.relation.clone(),
            e.belief_role.clone(),
            text(&e.players),
            text(&e.attrs),
        )
    });
    Ok(edges)
}

/// `value` as text to sort by.
fn text(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// The players of `kind` around belief `id` that the reader can see, by instance iid. One
/// value of a field is shown bare, several as a list.
async fn visible_players(
    scope: &ReadScope<'_>,
    id: &MemId,
    (relation, belief_role, role, ty): &PlayerKind,
    types: &Types,
) -> Result<HashMap<String, Vec<DomainEdgePlayer>>> {
    let keys = scope
        .key_hints
        .iter()
        .filter(|hint| hint.relation == *relation && hint.role == *role)
        .map(|hint| hint.key.as_str());
    // A type owns only valid labels, so a hint with any other never enters a query.
    let fields: BTreeSet<&str> = COMPACT_FIELDS
        .into_iter()
        .chain(keys)
        .filter(|field| types.owns(ty, field))
        .collect();
    let fields = Vec::from_iter(fields);
    let read = players_read(
        scope.actor,
        id,
        &Players {
            relation,
            belief_role,
            role,
            ty,
            fields: &fields,
            memory_item: types.memory_items.contains(ty),
        },
    );
    let mut found: HashMap<String, Vec<DomainEdgePlayer>> = HashMap::new();
    for doc in read.run(scope.snapshot).await? {
        if is_self(&doc)? {
            continue;
        }
        let mut shown = BTreeMap::new();
        for field in &fields {
            match row::list(&doc, field)? {
                [] => {}
                [one] => {
                    shown.insert((*field).to_owned(), one.clone());
                }
                many => {
                    shown.insert((*field).to_owned(), Value::Array(many.to_vec()));
                }
            }
        }
        found
            .entry(row::string(&doc, "rel")?.to_owned())
            .or_default()
            .push(DomainEdgePlayer {
                type_label: ty.clone(),
                fields: shown,
            });
    }
    Ok(found)
}
