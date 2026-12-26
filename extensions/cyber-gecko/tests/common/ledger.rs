//! The ledger with this extension's edges on it, and the schemas it needs.

use std::sync::Arc;

use cyber_gecko::CyberGecko;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::db::router::{DbError, TypeDbRouter};
use gecko_extension_api::GeckoExtension;
use gecko_ledger::{BeliefEdgeRegistry, ExtensionFragment, Ledger};

/// Applies the core, ledger and cyber schemas through `router`.
pub async fn apply_schemas(router: &mut TypeDbRouter) -> Result<(), DbError> {
    for schema in [
        CORE_SCHEMA,
        gecko_ledger::SCHEMA,
        CyberGecko::new().schema(),
    ] {
        router.apply_schema(schema).await?;
    }
    Ok(())
}

/// The ledger in `store`, with this extension's edges and no embedder.
pub fn ledger(store: Arc<RouterGraphStore>) -> Arc<Ledger> {
    let registry =
        BeliefEdgeRegistry::build(CORE_SCHEMA, &[ExtensionFragment::of(&CyberGecko::new())])
            .expect("the belief-edge registry");
    Arc::new(Ledger::new(store, None).with_belief_edges(registry))
}
