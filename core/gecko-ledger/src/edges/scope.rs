//! The scope of each kind of extension edge, kept in the graph so that a read applies it
//! whether or not the extension is loaded. It says nothing about what is believed, so
//! storing it leaves the head alone.

use std::collections::HashMap;

use gecko_extension_api::{EdgeScope, GraphReader, GraphWrite};

use super::Edges;
use crate::{Result, Store, row, tql};

/// Stores the scope of every registered edge whose stored one is missing or differs.
///
/// Of two processes that race the database may refuse one, which has nothing left to do
/// when the other stored the same.
pub(crate) async fn store(store: &dyn Store, edges: &Edges) -> Result<()> {
    let ops = outdated(store, edges).await?;
    if ops.is_empty() {
        return Ok(());
    }
    match store.write(&ops).await {
        Err(refused) if !outdated(store, edges).await?.is_empty() => Err(refused),
        _ => Ok(()),
    }
}

/// The writes that bring the stored scopes up to the declared ones.
async fn outdated(store: &dyn Store, edges: &Edges) -> Result<Vec<GraphWrite>> {
    let declared: Vec<_> = edges.registry.decls().collect();
    if declared.is_empty() {
        return Ok(Vec::new());
    }
    let stored = stored(store).await?;
    Ok(declared
        .into_iter()
        .filter(|decl| stored.get(decl.relation) != Some(&decl.scope))
        .map(|decl| tql::edges::scope_op(decl.relation, decl.scope))
        .collect())
}

/// The scope stored for each relation that has one.
pub(crate) async fn stored(
    reader: &(impl GraphReader + ?Sized),
) -> Result<HashMap<String, EdgeScope>> {
    tql::edges::scopes_read()
        .run(reader)
        .await?
        .iter()
        .map(|doc| {
            let scope = EdgeScope {
                recall: row::boolean(doc, "recall")?,
                anomaly_queue: row::boolean(doc, "queue")?,
            };
            Ok((row::string(doc, "relation")?.to_owned(), scope))
        })
        .collect()
}
