//! The harness of the live tests: a throwaway database per test, run contexts, raw rows,
//! stores that let a rival in at a chosen moment, and what a write left behind.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password).
#![allow(
    dead_code,
    reason = "each test binary uses its own part of the harness"
)]

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::FutureExt;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::ledger::{ActorClass, CallOutcome, Draft, Method, ObservationDraft};
use gecko_extension_api::{
    ActorId, DateTime, Embedder, EpistemicError, GraphReader, MemId, ProvenanceSource, RunContext,
    RunId, WriteClock,
};
use gecko_ledger::Ledger;
use gecko_semantic_index::StubEmbedder;
use serde_json::Value;

pub mod angle;
pub mod extension;
pub mod failing;
pub mod refusal;
pub mod rival;
pub mod scattered;
pub mod seed;

/// A throwaway database.
#[derive(Clone)]
pub struct Db {
    pub name: String,
    /// The connection the test's own reads, seeds and [`Db::ledger`] use.
    pub store: Arc<RouterGraphStore>,
}

/// Runs `test` on a database with the core and ledger schemas and a head, and deletes the
/// database whether the test passed or panicked.
pub async fn with_ledger(test: impl AsyncFnOnce(&Db)) {
    with_schema(async |db| {
        db.ledger().init().await.expect("write the head");
        test(db).await;
    })
    .await;
}

/// [`with_ledger`] without the head.
pub async fn with_schema(test: impl AsyncFnOnce(&Db)) {
    let name = format!("ledgertest_{}", RunId::new().to_string().to_lowercase());
    let outcome = AssertUnwindSafe(async {
        let mut router = router(&name);
        for schema in [CORE_SCHEMA, gecko_ledger::SCHEMA] {
            router.apply_schema(schema).await.expect("apply a schema");
        }
        let store = Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            router,
        ))));
        let db = Db {
            name: name.clone(),
            store,
        };
        test(&db).await;
    })
    .catch_unwind()
    .await;
    let deleted = delete(&name).await;
    if let Err(panic) = outcome {
        if let Err(undeleted) = deleted {
            eprintln!("{undeleted}");
        }
        resume_unwind(panic);
    }
    deleted.unwrap();
}

/// The database `name`, which has its schemas and its head, and which the caller deletes.
pub fn existing(name: &str) -> Db {
    let router = Arc::new(tokio::sync::Mutex::new(router(name)));
    Db {
        name: name.to_string(),
        store: Arc::new(RouterGraphStore::new(router)),
    }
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

/// Deletes the database, polling while the transactions a test left are closing.
async fn delete(database: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match router(database).delete_database(database).await {
            Ok(()) => return Ok(()),
            Err(e) if tokio::time::Instant::now() >= deadline => {
                return Err(format!("`{database}` was not deleted: {e}"));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// Everything a refused write must leave as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counts {
    /// Memory items of every kind.
    pub items: u64,
    pub agents: u64,
    pub runs: u64,
    /// Endings, rests-on and contradictions, withdrawn ones included.
    pub edges: u64,
    pub withdrawals: u64,
    pub derivations: u64,
    /// The head's stamp as stored; `None` without a head.
    pub head: Option<DateTime>,
}

impl Db {
    /// A ledger on the test's own connection, with no embedder.
    pub fn ledger(&self) -> Ledger {
        Ledger::new(self.store.clone(), None)
    }

    /// A store on a connection, write gate and stamper of its own, as another process has.
    pub fn other_store(&self) -> Arc<RouterGraphStore> {
        Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            router(&self.name),
        ))))
    }

    /// [`Db::other_store`] taking its stamps from `clock`.
    pub async fn store_with_clock(&self, clock: Arc<dyn WriteClock>) -> Arc<RouterGraphStore> {
        let handle = router(&self.name).graph_handle().await.expect("connect");
        Arc::new(RouterGraphStore::from_handle(handle.with_clock(clock)))
    }

    /// Applies `schema` over the ledger's, as an extension's is applied.
    pub async fn define(&self, schema: &str) {
        router(&self.name)
            .apply_schema(schema)
            .await
            .expect("apply an extension's schema");
    }

    /// The model of the embedding pair of belief `id`; `None` without a pair.
    pub async fn embedding_model(&self, id: &MemId) -> Option<String> {
        let docs = self
            .read(&format!(
                "match $b isa belief, has concept-id \"{id}\", has belief-embedding $v,
                   has embedding-model $m;
                 fetch {{ \"m\": $m }};"
            ))
            .await;
        docs.first().map(|doc| doc["m"].as_str().unwrap().into())
    }

    /// The beliefs that hold at world time `t`, or, given `c`, those that held at `t` by
    /// what was recorded up to `c` (SPEC 5.2), whoever may see them.
    pub async fn believed(&self, t: DateTime, c: Option<DateTime>) -> BTreeSet<String> {
        let literal = |at: DateTime| at.format("%Y-%m-%dT%H:%M:%S%.9f").to_string();
        let t = literal(t);
        let recorded = |var: &str| {
            c.map(|c| format!("{var} has created-at {var}c; {var}c <= {};", literal(c)))
                .unwrap_or_default()
        };
        self.read(&format!(
            "match
               $b isa belief, has concept-id $id, has valid-from $from; $from <= {t}; {}
               not {{ $b has valid-to $to; $to <= {t}; }};
               not {{
                 $e isa ending, links (ended: $b); {}
                 not {{ $e has effective-at $at; $at > {t}; }};
                 not {{ $w isa withdrawal, links (withdrawn: $e); {} }};
               }};
             fetch {{ \"id\": $id }};",
            recorded("$b"),
            recorded("$e"),
            recorded("$w")
        ))
        .await
        .iter()
        .map(|doc| doc["id"].as_str().unwrap().into())
        .collect()
    }

    /// The documents of a query without parameters.
    pub async fn read(&self, query: &str) -> Vec<Value> {
        self.store
            .read(query, &[], &[])
            .await
            .unwrap_or_else(|e| panic!("{e}\n{query}"))
    }

    pub async fn counts(&self) -> Counts {
        const COUNTED: [(&str, &str); 6] = [
            ("items", "$x isa memory-item;"),
            ("agents", "$x isa agent;"),
            ("runs", "$x isa doc-run;"),
            ("edges", "$x has edge-id $i;"),
            ("withdrawals", "$x isa withdrawal;"),
            ("derivations", "$x isa derivation;"),
        ];
        let functions: String = COUNTED
            .iter()
            .map(|(name, pattern)| {
                format!("with fun {name}() -> integer: match {pattern} return count($x);\n")
            })
            .collect();
        let fields: Vec<String> = COUNTED
            .iter()
            .map(|(name, _)| format!("\"{name}\": {name}()"))
            .collect();
        let docs = self
            .read(&format!(
                "{functions}match let $one = 1; fetch {{ {} }};",
                fields.join(", ")
            ))
            .await;
        let count = |name: &str| docs[0][name].as_u64().expect("a count");
        Counts {
            items: count("items"),
            agents: count("agents"),
            runs: count("runs"),
            edges: count("edges"),
            withdrawals: count("withdrawals"),
            derivations: count("derivations"),
            head: self.head().await,
        }
    }

    /// The stamp of the one head; `None` without a head.
    pub async fn head(&self) -> Option<DateTime> {
        let docs = self
            .read("match $h isa ledger-head, has last-stamp $l; fetch { \"l\": $l };")
            .await;
        assert!(docs.len() <= 1, "one head at most: {docs:?}");
        docs.first().map(|doc| datetime(&doc["l"]))
    }

    /// The `created-at` of item `id`.
    pub async fn created(&self, id: &MemId) -> DateTime {
        let docs = self
            .read(&format!(
                "match $x isa memory-item, has concept-id \"{id}\", has created-at $c;
                 fetch {{ \"c\": $c }};"
            ))
            .await;
        assert_eq!(docs.len(), 1, "one item `{id}`");
        datetime(&docs[0]["c"])
    }

    /// The `method` of belief `id`.
    pub async fn method(&self, id: &MemId) -> Method {
        let docs = self
            .read(&format!(
                "match $b isa belief, has concept-id \"{id}\", has method $m;
                 fetch {{ \"m\": $m }};"
            ))
            .await;
        assert_eq!(docs.len(), 1, "one belief `{id}`");
        Method::from_str(docs[0]["m"].as_str().unwrap()).expect("a method")
    }
}

/// The instant `s`, in RFC 3339.
pub fn at(s: &str) -> DateTime {
    s.parse().expect("an instant")
}

/// The instant a graph document holds.
pub fn datetime(value: &Value) -> DateTime {
    let text = value.as_str().expect("a datetime");
    let naive: chrono::NaiveDateTime = text.parse().expect("a datetime");
    naive.and_utc()
}

/// The own time of every run the contexts below mint.
pub const RUN_TIME: &str = "2026-03-10T00:00:00Z";

fn context(actor: &str, class: ActorClass) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, at(RUN_TIME)).with_class(class)
}

/// A new run of `actor` as a human.
pub fn human(actor: &str) -> RunContext {
    context(actor, ActorClass::Human)
}

/// A new run of `actor` as an agent.
pub fn agent(actor: &str) -> RunContext {
    context(actor, ActorClass::Agent)
}

/// A new run of `actor` as the host.
pub fn host(actor: &str) -> RunContext {
    context(actor, ActorClass::Host)
}

/// A new run of an actor that has no node in any graph.
pub fn fresh(class: ActorClass) -> RunContext {
    context(&format!("fresh-{}", RunId::new()), class)
}

/// A draft with the method the class of `ctx` requires: a human asserts, an agent names
/// none.
pub fn draft(ctx: &RunContext, text: &str, evidence: &[&MemId]) -> Draft {
    Draft {
        text: text.into(),
        method: (ctx.class == ActorClass::Human).then_some(Method::HumanAssertion),
        evidence: evidence.iter().copied().cloned().collect(),
        ..Draft::default()
    }
}

/// A host call with `outcome`.
pub fn call(outcome: CallOutcome) -> ObservationDraft {
    ObservationDraft {
        extension: "probe".into(),
        function: "check".into(),
        args_digest: "sha256:a".into(),
        result_digest: "sha256:r".into(),
        result_size: 42,
        outcome,
        summary: serde_json::json!({ "tests": 3 }),
    }
}

/// The full text of a refusal, with `id` blanked out: equal for two ids exactly when a
/// caller cannot tell their refusals apart.
pub fn refusal_of(err: &EpistemicError, id: &MemId) -> String {
    format!("{err} {err:?}").replace(id.as_str(), "<id>")
}

/// The stub embedder, counting the texts it embeds.
pub struct CountingEmbedder {
    stub: StubEmbedder,
    embedded: AtomicUsize,
}

impl CountingEmbedder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            stub: StubEmbedder::default_dim(),
            embedded: AtomicUsize::new(0),
        })
    }

    pub fn embedded(&self) -> usize {
        self.embedded.load(Ordering::SeqCst)
    }
}

impl Embedder for CountingEmbedder {
    fn model_id(&self) -> &str {
        self.stub.model_id()
    }

    fn dim(&self) -> usize {
        self.stub.dim()
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.stub.embed_query(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embedded.fetch_add(1, Ordering::SeqCst);
        self.stub.embed_document(text)
    }

    fn is_semantic(&self) -> bool {
        self.stub.is_semantic()
    }
}
