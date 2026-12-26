//! The harness of the live tests: a throwaway old database and a throwaway new one, and the
//! old store's own writer over the first.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password).
#![allow(
    dead_code,
    reason = "each test binary uses its own part of the harness"
)]

use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::Arc;
use std::time::Duration;

use cyber_gecko::CyberGecko;
use futures_util::FutureExt;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::{
    ActorId, BeliefDraft, DateTime, GeckoExtension, GraphReader, GraphSnapshots, GraphStore,
    GraphWrite, ProvenanceSource, RunContext, RunId,
};
use gecko_ledger::Ledger;
use gecko_ledger_import::{Export, Source, export};
use gecko_semantic_index::StubEmbedder;
use mem_gecko::{BeliefEdgeRegistry, ExtensionFragment, MemGecko, MemWriter};
use serde_json::Value;

/// The types of the cyber extension. Its functions read claims through the old store's.
const CYBER_TYPES: &str =
    include_str!("../../../../extensions/cyber-gecko/schema/cyber_schema.tql");

/// The nodes both databases have, as a sync of the same bundle leaves them.
const NODES: &str = r#"insert
  $rule isa concept, has concept-id "rules/a", has title "Rule";
  $technique isa attack-pattern, has concept-id "attack/T1059", has title "Scripting", has attack-id "T1059";"#;

/// A throwaway database.
pub struct Db {
    pub name: String,
    pub store: Arc<RouterGraphStore>,
}

/// Runs `test` on an old database and on a new one with a head, both with the cyber types and
/// [`NODES`], and deletes them whether the test passed or panicked.
pub async fn with_databases(test: impl AsyncFnOnce(&Db, &Db)) {
    let [old, new] = [(); 2].map(|()| format!("ledgertest_{}", RunId::new()).to_lowercase());
    let outcome = AssertUnwindSafe(async {
        let mem = MemGecko::new();
        let old = Db::create(&old, mem.schema()).await;
        let new = Db::create(&new, gecko_ledger::SCHEMA).await;
        new.ledger().init().await.expect("write the head");
        test(&old, &new).await;
    })
    .catch_unwind()
    .await;
    let deleted = [delete(&old).await, delete(&new).await];
    if let Err(panic) = outcome {
        deleted
            .iter()
            .filter_map(|d| d.as_ref().err())
            .for_each(|e| eprintln!("{e}"));
        resume_unwind(panic);
    }
    deleted.into_iter().for_each(|deleted| deleted.unwrap());
}

fn router(database: &str) -> TypeDbRouter {
    TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: database.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    })
}

/// Deletes the database if it is there, polling while the transactions a test left are
/// closing.
async fn delete(database: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut router = router(database);
        let names = router.list_databases().await.map_err(|e| e.to_string())?;
        if !names.iter().any(|name| name == database) {
            return Ok(());
        }
        match router.delete_database(database).await {
            Ok(()) => return Ok(()),
            Err(e) if tokio::time::Instant::now() >= deadline => {
                return Err(format!("`{database}` was not deleted: {e}"));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

impl Db {
    async fn create(name: &str, memory: &str) -> Self {
        let mut router = router(name);
        for schema in [CORE_SCHEMA, memory, CYBER_TYPES] {
            router.apply_schema(schema).await.expect("apply a schema");
        }
        let router = Arc::new(tokio::sync::Mutex::new(router));
        let db = Self {
            name: name.to_owned(),
            store: Arc::new(RouterGraphStore::new(router)),
        };
        db.write(NODES).await;
        db
    }

    pub fn ledger(&self) -> Ledger {
        Ledger::new(self.store.clone(), None)
    }

    /// The old store's writer, with an embedder, the cyber edges and the retrieval ledger on.
    pub fn old_writer(&self) -> Arc<MemWriter> {
        let (mem, cyber) = (MemGecko::new(), CyberGecko::new());
        let fragments = [ExtensionFragment::of(&cyber)];
        let edges = BeliefEdgeRegistry::build(CORE_SCHEMA, mem.schema(), &fragments);
        Arc::new(
            MemWriter::new(
                self.store.clone(),
                Some(Arc::new(StubEmbedder::default_dim())),
            )
            .with_retrieval_provenance(true)
            .with_belief_edges(edges.expect("the cyber edges are valid")),
        )
    }

    pub async fn export(&self) -> Export {
        let (snapshot, schema) = self.source().await;
        let source = Source {
            snapshot: &*snapshot,
            schema: &schema,
        };
        export(source).await.expect("export")
    }

    /// A snapshot of this database, and its schema.
    pub async fn source(&self) -> (Box<dyn GraphReader + '_>, String) {
        let snapshot = self.store.snapshot().await.expect("a snapshot");
        let schema = router(&self.name).database_schema().await;
        (snapshot, schema.expect("the schema"))
    }

    pub async fn write(&self, query: &str) {
        let op = GraphWrite::single(query.to_owned(), Vec::<String>::new(), Vec::new());
        let written = self.store.write(&[op]).await;
        written.unwrap_or_else(|e| panic!("{e}\n{query}"));
    }

    /// The documents of a query without parameters, sorted.
    pub async fn read(&self, query: &str) -> Vec<Value> {
        let docs = self.store.read(query, &[], &[]).await;
        let mut docs = docs.unwrap_or_else(|e| panic!("{e}\n{query}"));
        docs.sort_by_key(Value::to_string);
        docs
    }

    /// How many of `pattern`'s `$x` there are.
    pub async fn count(&self, pattern: &str) -> usize {
        let query = format!("match {pattern} select $x; distinct; fetch {{ \"x\": iid($x) }};");
        self.read(&query).await.len()
    }
}

/// The instant `s`, in RFC 3339.
pub fn at(s: &str) -> DateTime {
    s.parse().expect("an instant")
}

/// A new run of `actor`, whose own time is in March 2026.
pub fn run(actor: &str, source: ProvenanceSource) -> RunContext {
    RunContext::new(ActorId::new(actor), source, at("2026-03-10T00:00:00Z"))
}

pub fn manual(actor: &str) -> RunContext {
    run(actor, ProvenanceSource::Manual)
}

pub fn tool(actor: &str) -> RunContext {
    run(
        actor,
        ProvenanceSource::Tool {
            name: "probe".into(),
        },
    )
}

pub fn draft(text: &str) -> BeliefDraft {
    BeliefDraft {
        text: text.into(),
        visibility: None,
        confidence: None,
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}
