//! The oracle's database: one throwaway TypeDB database per test, wiped per case.

use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::{
    EpistemicError, GeckoExtension, GraphReader, GraphStore, GraphValue, GraphWrite,
};
use tokio::sync::Mutex;
use ulid::Ulid;

const CORE_SCHEMA: &str = include_str!("../../../gecko-engine/schema/core_schema.tql");

/// The concepts resolutions are seeded over, written at the start of every case.
pub const CONCEPTS: [&str; 4] = ["oracle/k0", "oracle/k1", "oracle/k2", "oracle/k3"];

/// A throwaway database with core and mem schema, and the runtime that drives it.
/// Dropping it deletes the database without panicking.
pub struct Db {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub router: Arc<Mutex<TypeDbRouter>>,
    pub name: String,
}

fn storage(e: impl std::fmt::Display) -> EpistemicError {
    EpistemicError::Storage(e.to_string())
}

impl Db {
    /// Creates `memoracle_<ulid>` and applies core and mem schema.
    pub fn create() -> Db {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime"),
        );
        let name = format!("memoracle_{}", Ulid::generate().to_string().to_lowercase());
        let router = rt.block_on(async {
            let mut router = TypeDbRouter::new(DbConfig {
                address: "localhost:1729".to_string(),
                database: name.clone(),
                username: "admin".to_string(),
                password: "password".to_string(),
                tls: TlsMode::Disabled,
            });
            router.apply_schema(CORE_SCHEMA).await.expect("core schema");
            router
                .apply_schema(mem_gecko::MemGecko::new().schema())
                .await
                .expect("mem schema");
            router
        });
        Db {
            rt,
            router: Arc::new(Mutex::new(router)),
            name,
        }
    }

    /// A store over the database's shared router.
    pub fn store(&self) -> RouterGraphStore {
        RouterGraphStore::new(self.router.clone())
    }

    /// Deletes every relation, then every entity, then every attribute instance, in
    /// one transaction.
    pub async fn reset(&self) -> Result<(), EpistemicError> {
        let mut router = self.router.lock().await;
        let tx = router.begin_write().await.map_err(storage)?;
        for kind in ["relation", "entity", "attribute"] {
            tx.query(&format!("match {kind} $t; $x isa! $t; delete $x;"))
                .await
                .map_err(storage)?;
        }
        tx.commit().await.map_err(storage)
    }

    /// Writes the concept pool [`CONCEPTS`].
    pub async fn seed_concepts(&self) -> Result<(), EpistemicError> {
        let writes: Vec<GraphWrite> = CONCEPTS
            .iter()
            .map(|id| {
                GraphWrite::single(
                    "given $id: string; insert $k isa concept, has concept-id == $id;",
                    vec!["id".into()],
                    vec![GraphValue::from(*id)],
                )
            })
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
                        eprintln!("memory oracle: dropping {name} failed: {e}");
                        return;
                    }
                }
            }
            eprintln!("memory oracle: {name} still in use after retries; leaving it");
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            eprintln!(
                "memory oracle: {} dropped inside a runtime; leaving it",
                self.name
            );
            return;
        }
        rt.block_on(delete);
    }
}
