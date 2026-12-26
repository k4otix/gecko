//! Reading an old database into an [`Export`].

use std::collections::HashMap;

use gecko_extension_api::{EpistemicError, GraphValue};
use serde_json::Value;

use crate::file::Attrs;
use crate::schema_text::{self, Attributes};
use crate::tql::old;
use crate::{Entity, Error, Export, Player, Relation, Result, Source};

/// The key by which a node with several is named: bundles keep it across a new sync.
const CONCEPT_ID: &str = "concept-id";

/// Reads everything the memory layer of `source` holds but the embeddings, in an order that
/// depends on nothing but the contents.
pub async fn export(source: Source<'_>) -> Result<Export> {
    let schema = schema_text::attributes(source.schema);
    let mut entities = Vec::new();
    for (ty, key) in old::ENTITIES {
        let mut attrs = attributes(
            &old::entity_attributes_read(ty, key)
                .run(source.snapshot)
                .await?,
            "id",
            &schema,
        )?;
        for doc in old::entities_read(ty, key).run(source.snapshot).await? {
            let id = string(&doc, "id")?;
            entities.push(Entity {
                kind: string(&doc, "kind")?.to_owned(),
                attrs: attrs.remove(id).unwrap_or_default(),
                id: id.to_owned(),
            });
        }
    }
    entities.sort_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));

    let mut players = players(source, &schema).await?;
    let mut attrs = attributes(
        &old::relation_attributes_read().run(source.snapshot).await?,
        "iid",
        &schema,
    )?;
    let mut relations = Vec::new();
    for doc in old::relations_read().run(source.snapshot).await? {
        let iid = string(&doc, "iid")?;
        relations.push(Relation {
            kind: string(&doc, "kind")?.to_owned(),
            attrs: attrs.remove(iid).unwrap_or_default(),
            players: players.remove(iid).unwrap_or_default(),
        });
    }
    relations.sort_by_cached_key(|r| (r.kind.clone(), format!("{:?}{:?}", r.players, r.attrs)));
    Ok(Export {
        entities,
        relations,
    })
}

/// The players of each relation, by its iid, each named by its key.
async fn players(source: Source<'_>, schema: &Attributes) -> Result<HashMap<String, Vec<Player>>> {
    let docs = old::players_read().run(source.snapshot).await?;
    let mut keys: HashMap<String, (String, GraphValue)> = HashMap::new();
    for doc in old::player_keys_read(schema.keys.iter())
        .run(source.snapshot)
        .await?
    {
        let label = string(&doc, "label")?;
        let player = string(&doc, "player")?;
        let better = match keys.get(player) {
            Some((held, _)) => label == CONCEPT_ID || (held != CONCEPT_ID && label < held.as_str()),
            None => true,
        };
        if better {
            let value = scalar(label, &doc, schema)?;
            keys.insert(player.to_owned(), (label.to_owned(), value));
        }
    }
    let mut players: HashMap<String, Vec<Player>> = HashMap::new();
    for doc in &docs {
        let kind = string(doc, "kind")?;
        let (key, id) = keys.get(string(doc, "player")?).cloned().ok_or_else(|| {
            storage(format!(
                "a `{kind}` that memory links to has no key to name it by"
            ))
        })?;
        let role = string(doc, "role")?;
        players
            .entry(string(doc, "iid")?.to_owned())
            .or_default()
            .push(Player {
                role: role.rsplit(':').next().unwrap_or(role).to_owned(),
                kind: kind.to_owned(),
                key,
                id,
            });
    }
    for linked in players.values_mut() {
        linked.sort_by_cached_key(|p| format!("{p:?}"));
    }
    Ok(players)
}

/// The attributes of each owner, which the field `owner` of its documents names.
fn attributes(docs: &[Value], owner: &str, schema: &Attributes) -> Result<HashMap<String, Attrs>> {
    let mut owners: HashMap<String, Attrs> = HashMap::new();
    for doc in docs {
        let label = string(doc, "label")?;
        let value = scalar(label, doc, schema)?;
        owners
            .entry(string(doc, owner)?.to_owned())
            .or_default()
            .entry(label.to_owned())
            .or_default()
            .push(value);
    }
    for values in owners.values_mut().flat_map(|attrs| attrs.values_mut()) {
        values.sort_by_cached_key(|value| format!("{value:?}"));
    }
    Ok(owners)
}

/// The field `value` of `doc`, a value of the attribute `label`, as its type has it: JSON
/// alone does not tell a datetime from a string.
fn scalar(label: &str, doc: &Value, schema: &Attributes) -> Result<GraphValue> {
    let value = doc.get("value").unwrap_or(&Value::Null);
    let ty = schema.values.get(label).map(String::as_str);
    let read = match ty {
        Some("string") => value.as_str().map(|s| GraphValue::String(s.to_owned())),
        Some("datetime") => value
            .as_str()
            .and_then(|s| s.parse::<chrono::NaiveDateTime>().ok())
            .map(|naive| GraphValue::Datetime(naive.and_utc())),
        Some("double") => value.as_f64().map(GraphValue::Double),
        Some("integer") => value.as_i64().map(GraphValue::Long),
        Some("boolean") => value.as_bool().map(GraphValue::Boolean),
        _ => None,
    };
    read.ok_or_else(|| {
        storage(format!(
            "cannot export the value {value} of attribute `{label}`, whose type is {}",
            ty.unwrap_or("not declared")
        ))
    })
}

/// The string `key` of `doc`.
pub(crate) fn string<'a>(doc: &'a Value, key: &str) -> Result<&'a str> {
    doc.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| storage(format!("a graph document lacks a string `{key}`: {doc}")))
}

pub(crate) fn storage(message: String) -> Error {
    EpistemicError::Storage(message).into()
}
