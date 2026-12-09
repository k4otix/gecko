//! The oracle's database: one throwaway TypeDB database per test, wiped per case.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use cyber_gecko::CyberGecko;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, DbError, TlsMode, TypeDbRouter};
use gecko_engine::db::write_stamp::FixedClock;
use gecko_extension_api::{
    BeliefEdgeWriter, EpistemicError, GeckoExtension, GraphReader, GraphStore, GraphWrite,
};
use mem_gecko::{BeliefEdgeRegistry, MemGecko, MemWriter};
use tokio::sync::Mutex;

/// A throwaway database with core, mem and cyber schema, and the runtime that drives
/// it. Dropping it deletes the database without panicking.
pub struct Db {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub router: Arc<Mutex<TypeDbRouter>>,
    pub name: String,
    pub registry: BeliefEdgeRegistry,
}

/// A router error as the oracle reads it: an unreachable server is an infrastructure
/// fault, anything else a storage error.
pub fn db_error(e: DbError) -> EpistemicError {
    match e {
        DbError::Unreachable(m) => EpistemicError::Unreachable(m),
        other => EpistemicError::Storage(other.to_string()),
    }
}

/// The belief-edge registry of core, mem and cyber.
pub fn registry() -> BeliefEdgeRegistry {
    BeliefEdgeRegistry::from_extensions(
        CORE_SCHEMA,
        &[mem_gecko::extension(), cyber_gecko::extension()],
    )
    .expect("belief-edge registry")
}

/// A multi-thread runtime for one test.
pub fn runtime() -> Arc<tokio::runtime::Runtime> {
    Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime"),
    )
}

/// A router for `database` on `address`.
pub fn router(address: &str, database: &str) -> TypeDbRouter {
    TypeDbRouter::new(DbConfig {
        address: address.to_string(),
        database: database.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    })
}

impl Db {
    /// Creates `cyberoracle_<uuid>` and applies core, mem and cyber schema.
    pub fn create() -> Db {
        let name = format!("cyberoracle_{}", uuid::Uuid::new_v4().simple());
        // The guard exists before the first schema apply creates the database, so a
        // failed apply still drops it.
        let db = Db {
            rt: runtime(),
            router: Arc::new(Mutex::new(router("localhost:1729", &name))),
            name,
            registry: registry(),
        };
        db.rt.block_on(async {
            let mut router = db.router.lock().await;
            router.apply_schema(CORE_SCHEMA).await.expect("core schema");
            for ext in [
                Box::new(MemGecko::new()) as Box<dyn GeckoExtension>,
                Box::new(CyberGecko::new()),
            ] {
                router
                    .apply_schema(ext.schema())
                    .await
                    .unwrap_or_else(|e| panic!("{} schema: {e}", ext.name()));
            }
        });
        db
    }

    /// A store over the database's shared router.
    pub fn store(&self) -> RouterGraphStore {
        RouterGraphStore::new(self.router.clone())
    }

    /// Deletes every relation, then every entity, then every attribute instance, in
    /// one transaction.
    pub async fn reset(&self) -> Result<(), EpistemicError> {
        let writes: Vec<GraphWrite> = ["relation", "entity", "attribute"]
            .iter()
            .map(|kind| GraphWrite::plain(format!("match {kind} $t; $x isa! $t; delete $x;")))
            .collect();
        self.store().write(&writes).await.map(|_| ())
    }

    /// The number of entity and relation instances in the database.
    pub async fn counts(&self) -> Result<(usize, usize), EpistemicError> {
        let store = self.store();
        let mut out = [0; 2];
        for (i, kind) in ["entity", "relation"].into_iter().enumerate() {
            out[i] = store
                .read(
                    &format!("match {kind} $t; $x isa! $t; fetch {{ \"t\": $t }};"),
                    &[],
                    &[],
                )
                .await?
                .len();
        }
        Ok((out[0], out[1]))
    }

    /// A memory writer and its cyber belief-edge writer, both stamping every write
    /// exactly `t` and reading `t` as their clock.
    pub async fn claim_writer_at(
        &self,
        t: DateTime<Utc>,
    ) -> Result<(Arc<MemWriter>, Arc<dyn BeliefEdgeWriter>), EpistemicError> {
        let clock = Arc::new(FixedClock(t));
        let handle = self
            .router
            .lock()
            .await
            .graph_handle()
            .await
            .map_err(db_error)?
            .with_clock(clock.clone());
        let mem = Arc::new(
            MemWriter::new(Arc::new(RouterGraphStore::from_handle(handle)), None, None)
                .with_clock(clock)
                .with_belief_edges(self.registry.clone()),
        );
        let edges = mem
            .edge_writer_for("cyber-gecko")
            .map_err(|e| EpistemicError::Storage(e.to_string()))?;
        Ok((mem, edges))
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let (rt, router, name) = (self.rt.clone(), self.router.clone(), self.name.clone());
        let delete = async move {
            let mut router = router.lock().await;
            for _ in 0..30 {
                match router.delete_database(&name).await {
                    Ok(()) => return,
                    Err(e) if e.to_string().contains("in use") => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    Err(e) => {
                        eprintln!("cyber oracle: dropping {name} failed: {e}");
                        return;
                    }
                }
            }
            eprintln!("cyber oracle: {name} still in use after retries; leaving it");
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            eprintln!(
                "cyber oracle: {} dropped inside a runtime; leaving it",
                self.name
            );
            return;
        }
        rt.block_on(delete);
    }
}
