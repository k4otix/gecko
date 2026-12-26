//! Writing an [`Export`] to a new database.

use std::collections::HashMap;

use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphValue, GraphWrite, is_schema_label,
};

use crate::export::string;
use crate::plan::{Item, Plan, plan};
use crate::tql::new;
use crate::{Error, Export, Player, Report, Result};

/// How many rows one query carries.
const ROWS: usize = 500;

/// Writes the memory in `export` to `target`, a run-ledger database that holds none, and
/// returns what became of each kind of row.
///
/// Everything goes in one transaction, whose last write moves the head from where it was
/// found to the greatest imported stamp. So an import is whole or absent, a second one is
/// refused, and one that races with another writer fails.
///
/// The concepts and other nodes that memory links to must be there already.
pub async fn import(target: &dyn gecko_ledger::Store, export: &Export) -> Result<Report> {
    let plan = plan(export)?;
    let head = {
        let snapshot = target.snapshot().await?;
        let head = empty_head(&*snapshot).await?;
        check_labels(&plan)?;
        check_players(&*snapshot, &plan).await?;
        head
    };
    let mut ops = ops(&plan);
    if let Some(greatest) = plan.head {
        if greatest <= head {
            let why = format!("its head is at {head}, not before the imported stamp {greatest}");
            return Err(Error::Target(why));
        }
        ops.push(new::head_op(head, greatest));
    }
    target.write(&ops).await?;
    Ok(plan.report)
}

/// The stamp of the head of a database that holds a ledger and no memory.
async fn empty_head(snapshot: &dyn GraphReader) -> Result<DateTime> {
    let docs = match new::head_read().run(snapshot).await {
        Err(EpistemicError::SchemaMismatch { .. }) => {
            return target("the new database does not have the run ledger's schema");
        }
        docs => docs?,
    };
    let Some(doc) = docs.first() else {
        return target("the ledger of the new database is not initialised");
    };
    if !new::any_row_read().run(snapshot).await?.is_empty() {
        return target("the new database already holds memory");
    }
    datetime(string(doc, "stamp")?)
}

fn target<T>(why: &str) -> Result<T> {
    Err(Error::Target(why.to_owned()))
}

/// A datetime as a graph document has it.
pub(crate) fn datetime(text: &str) -> Result<DateTime> {
    text.parse::<chrono::NaiveDateTime>()
        .map(|naive| naive.and_utc())
        .map_err(|e| EpistemicError::Storage(format!("`{text}` is no datetime: {e}")).into())
}

/// Every link of a row to a node, except to one whose kind the import itself writes.
fn outside(plan: &Plan) -> impl Iterator<Item = (&Player, String)> {
    const WRITTEN: [&str; 5] = ["belief", "episode", "anomaly", "agent", "doc-run"];
    let origins = items(plan).flat_map(|item| {
        let players = item.origins.iter().flat_map(|origin| &origin.players);
        players.map(|player| (player, format!("the source of `{}`", item.id)))
    });
    let edges = plan.extension_edges.iter().flat_map(|edge| {
        let players = edge.players.iter();
        players.map(|player| (player, format!("the {} of a {}", player.role, edge.kind)))
    });
    origins
        .chain(edges)
        .filter(|(player, _)| !WRITTEN.contains(&&*player.kind))
}

fn items(plan: &Plan) -> impl Iterator<Item = &Item> {
    (plan.episodes.iter().map(|e| &e.item))
        .chain(plan.beliefs.iter().map(|b| &b.item))
        .chain(plan.contradictions.iter().map(|c| &c.item))
}

/// Refuses a label that could not be put into a query: the file is input like any other.
fn check_labels(plan: &Plan) -> Result<()> {
    let origins = items(plan).flat_map(|item| &item.origins);
    let players = (origins.flat_map(|origin| &origin.players))
        .chain(plan.extension_edges.iter().flat_map(|edge| &edge.players));
    let mut labels: Vec<&str> = players
        .flat_map(|p| [&*p.role, &*p.kind, &*p.key])
        .collect();
    for edge in &plan.extension_edges {
        labels.push(&edge.kind);
        labels.extend(edge.attrs.keys().map(String::as_str));
    }
    match labels.into_iter().find(|label| !is_schema_label(label)) {
        Some(label) => Err(Error::File(format!("`{label}` is not a label"))),
        None => Ok(()),
    }
}

/// Checks that every node outside the ledger that memory links to is there, once.
async fn check_players(snapshot: &dyn GraphReader, plan: &Plan) -> Result<()> {
    let mut found: HashMap<String, usize> = HashMap::new();
    let mut missing = Vec::new();
    for (player, link) in outside(plan) {
        let node = format!("{} with {} {}", player.kind, player.key, shown(&player.id));
        let n = match found.get(&node) {
            Some(n) => *n,
            None => new::player_read(player).run(snapshot).await?.len(),
        };
        if n != 1 && !found.contains_key(&node) {
            let many = if n > 1 { " names several nodes" } else { "" };
            missing.push(format!("{node}{many}, {link}"));
        }
        found.insert(node, n);
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Error::MissingPlayers(missing))
    }
}

fn shown(id: &GraphValue) -> String {
    match id {
        GraphValue::String(s) => format!("`{s}`"),
        other => format!("{other:?}"),
    }
}

/// The writes of `plan` but the head's, each after those of the rows it links.
fn ops(plan: &Plan) -> Vec<GraphWrite> {
    let origins = items(plan).flat_map(|i| i.origins.iter().map(move |o| new::origin_op(i, o)));
    let tools = plan
        .runs
        .iter()
        .flat_map(|run| run.tools.iter().map(|tool| new::tool_op(&run.id, tool)));
    let phases: [Vec<GraphWrite>; 5] = [
        plan.agents.iter().map(|id| new::agent_op(id)).collect(),
        plan.runs.iter().map(new::run_op).chain(tools).collect(),
        (plan.episodes.iter().map(new::episode_op))
            .chain(plan.beliefs.iter().map(new::belief_op))
            .collect(),
        plan.contradictions
            .iter()
            .map(new::contradiction_op)
            .collect(),
        items(plan)
            .map(new::owner_op)
            .chain(origins)
            .chain(plan.derivations.iter().map(new::derivation_op))
            .chain(plan.endings.iter().map(new::ending_op))
            .chain(plan.rests_on.iter().map(new::rests_on_op))
            .chain(plan.extension_edges.iter().map(new::extension_edge_op))
            .collect(),
    ];
    phases.into_iter().flat_map(batched).collect()
}

/// `ops` with those of one query joined into ops of up to [`ROWS`] rows, in the order in which
/// each query first comes.
fn batched(ops: Vec<GraphWrite>) -> Vec<GraphWrite> {
    let mut joined: Vec<GraphWrite> = Vec::new();
    let mut open: HashMap<String, usize> = HashMap::new();
    for op in ops {
        match open.get(&op.query) {
            Some(&at) if joined[at].rows.len() < ROWS => joined[at].rows.extend(op.rows),
            _ => {
                open.insert(op.query.clone(), joined.len());
                joined.push(op);
            }
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Entity, Relation};

    /// catches: TypeQL in an edited file run as part of a write.
    #[test]
    fn a_label_that_is_none_is_refused_wherever_it_stands() {
        let injected = "x; delete $y";
        let id = |id: &str| GraphValue::String(id.into());
        let player = |role: &str, kind: &str, key: &str| Player {
            role: role.into(),
            kind: kind.into(),
            key: key.into(),
            id: id("rules/a"),
        };
        let edge = |kind: &str, label: &str, player: Player| Relation {
            kind: kind.into(),
            attrs: [(label.to_owned(), vec![id("x")])].into(),
            players: vec![player],
        };
        let mut origins = Plan::default();
        origins.episodes.push(crate::plan::Episode {
            item: Item {
                id: "mem/ep/1".into(),
                owner: "ann".into(),
                audience: gecko_extension_api::ledger::Audience::Private,
                created: DateTime::UNIX_EPOCH,
                origins: vec![crate::plan::Origin {
                    kind: None,
                    players: vec![player("origin", "doc-run", injected)],
                }],
            },
            text: String::new(),
            event_time: DateTime::UNIX_EPOCH,
        });
        let edges = [
            edge(injected, "a", player("r", "k", "i")),
            edge("e", injected, player("r", "k", "i")),
            edge("e", "a", player(injected, "k", "i")),
            edge("e", "a", player("r", injected, "i")),
            edge("e", "a", player("r", "k", injected)),
        ];
        let edges = edges.map(|edge| Plan {
            extension_edges: vec![edge],
            ..Plan::default()
        });
        for plan in edges.into_iter().chain([origins]) {
            match check_labels(&plan) {
                Err(Error::File(message)) => assert!(message.contains(injected), "{message}"),
                other => panic!("{plan:?}: {other:?}"),
            }
        }
    }

    /// catches: rows lost or put out of their phase where a query has more than one op holds.
    #[test]
    fn a_large_kind_is_split_into_ops_that_hold_every_row() {
        let agent = |n: usize| Entity {
            kind: "agent".into(),
            id: format!("a{n}"),
            attrs: Default::default(),
        };
        let export = Export {
            entities: (0..2 * ROWS + 1).map(agent).collect(),
            relations: Vec::new(),
        };
        let ops = ops(&plan(&export).unwrap());
        let sizes: Vec<usize> = ops.iter().map(|op| op.rows.len()).collect();
        assert_eq!(sizes, [ROWS, ROWS, 1]);
        let ids = ops.iter().flat_map(|op| &op.rows).flatten().cloned();
        let written = (0..2 * ROWS + 1).map(|n| GraphValue::String(format!("a{n}")));
        assert!(ids.eq(written));
    }
}
