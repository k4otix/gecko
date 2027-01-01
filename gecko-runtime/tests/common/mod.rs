//! What the live runtime tests share: a runtime on `localhost:1729`, databases of unique
//! names that delete themselves, and one-line memory operations.
#![allow(dead_code)]

#[cfg(feature = "cyber")]
pub mod attack;
#[cfg(feature = "cyber")]
pub mod cyber;
#[cfg(feature = "cyber")]
pub mod flows;
#[cfg(feature = "cyber")]
pub mod sources;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_extension_api::{Embedder, EpistemicError};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{
    ActorName, AssertOpts, AssertOutcome, Audience, BeliefDraft, Candidate, ConnectionOpts,
    ContestOpts, ContestOutcome, Database, EndOpts, EndOutcome, ErrorEnvelope, GeckoConfig,
    GeckoRuntime, IngestOpts, MemSession, Message, Method, ObserveOpts, ProvenanceSource,
    QueryOpts, QueryPayload, RestsOnOpts, RestsOnOutcome, RuntimeError, Surface, WithdrawOpts,
};
use gecko_semantic_index::StubEmbedder;

pub const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
pub fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

pub fn shared() -> Arc<SharedConnection> {
    Arc::new(SharedConnection::new(DbConfig {
        address: LIVE.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }))
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
pub struct Cleanup(pub String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let _ = shared().router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

pub fn conn(address: &str) -> ConnectionOpts {
    ConnectionOpts {
        address: Some(address.to_string()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
}

pub fn runtime_of(cfg: GeckoConfig) -> GeckoRuntime {
    GeckoRuntime::new(cfg, conn(LIVE))
}

/// A config whose semantic recall, when `embedder` is given, is enabled with it.
pub fn config(embedder: Option<&str>) -> GeckoConfig {
    let semantic_index = match embedder {
        Some(embedder) => SemanticIndexConfig {
            enabled: true,
            embedder: embedder.to_string(),
            ..SemanticIndexConfig::default()
        },
        None => SemanticIndexConfig::default(),
    };
    GeckoConfig {
        semantic_index,
        ..GeckoConfig::default()
    }
}

pub fn runtime(embedder: Option<&str>) -> GeckoRuntime {
    runtime_of(config(embedder))
}

/// A fresh database with its schema, deleted when the second value is dropped.
pub async fn fresh(rt: &GeckoRuntime, prefix: &str) -> (Database, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema");
    (db, cleanup)
}

pub fn as_actor(db: &Database, actor: &str) -> Database {
    db.with_actor(ActorName::try_from(actor.to_string()).unwrap())
}

/// A session of a person who acts as `actor`.
pub fn person(db: &Database, actor: &str) -> MemSession {
    as_actor(db, actor).mem_session(Surface::Http)
}

/// A session of a model that acts as `actor`.
pub fn agent(db: &Database, actor: &str) -> MemSession {
    as_actor(db, actor).mem_session(Surface::Mcp)
}

pub fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
}

pub fn observe_opts(text: &str) -> ObserveOpts {
    ObserveOpts {
        text: text.into(),
        event_time: None,
        source: tool("observe"),
    }
}

pub fn ingest_opts(text: &str, visibility: Option<Audience>) -> IngestOpts {
    IngestOpts {
        messages: vec![Message {
            text: format!("the message of {text}"),
            ..Message::default()
        }],
        candidates: vec![Candidate {
            text: text.into(),
            from: vec![0],
            confidence: None,
        }],
        visibility,
        source: tool("ingest"),
    }
}

pub async fn observe(s: &MemSession, text: &str) -> String {
    s.observe(observe_opts(text)).await.expect("observe").id
}

/// A draft at confidence 0.5.
pub fn draft(text: &str, evidence: &[&str], method: Option<Method>) -> BeliefDraft {
    BeliefDraft {
        text: text.into(),
        method,
        evidence: evidence.iter().map(|id| id.to_string()).collect(),
        confidence: Some(0.5),
        ..BeliefDraft::default()
    }
}

pub fn assert_opts(draft: BeliefDraft) -> AssertOpts {
    AssertOpts {
        draft,
        proceed: false,
        replaces: None,
        source: tool("assert"),
    }
}

/// The belief a call wrote.
pub fn written(outcome: AssertOutcome) -> String {
    match outcome {
        AssertOutcome::Written { id, .. } => id,
        other => panic!("nothing was written: {other:?}"),
    }
}

/// Asserts `text`, private to the session's actor, and returns its id. A person says it
/// themselves; an agent's method is the ledger's to decide.
pub async fn assert(s: &MemSession, text: &str, evidence: &[&str]) -> String {
    let human = s.class() == gecko_runtime::ActorClass::Human;
    let method = human.then_some(Method::HumanAssertion);
    assert_by(s, text, evidence, method).await
}

pub async fn assert_by(
    s: &MemSession,
    text: &str,
    evidence: &[&str],
    method: Option<Method>,
) -> String {
    let opts = assert_opts(draft(text, evidence, method));
    written(s.assert(opts).await.expect("assert"))
}

/// Asserts a belief of a person for the whole team, and returns its id.
pub async fn assert_team(s: &MemSession, text: &str) -> String {
    let opts = assert_opts(BeliefDraft {
        visibility: Some(gecko_runtime::Audience::Team),
        ..draft(text, &[], Some(Method::HumanAssertion))
    });
    written(s.assert(opts).await.expect("assert"))
}

/// Ending `id` as wrong, with no successor.
pub fn end_opts(id: &str) -> EndOpts {
    EndOpts {
        id: id.into(),
        reason: Some("wrong".into()),
        effective_at: None,
        successor: None,
        same_claim: false,
        max_entrenchment: None,
        source: tool("end"),
    }
}

pub async fn end(s: &MemSession, id: &str) -> EndOutcome {
    s.end(end_opts(id)).await.expect("end")
}

pub fn withdraw_opts(id: &str) -> WithdrawOpts {
    WithdrawOpts {
        id: id.into(),
        reason: Some("a slip".into()),
        source: tool("withdraw"),
    }
}

pub async fn contest(s: &MemSession, a: &str, b: &str) -> ContestOutcome {
    let opts = ContestOpts {
        claims: vec![a.into(), b.into()],
        source: tool("contest"),
    };
    s.contest(opts).await.expect("contest")
}

pub async fn rests_on(s: &MemSession, resting: &str, assumption: &str) -> RestsOnOutcome {
    let opts = RestsOnOpts {
        resting: resting.into(),
        assumptions: vec![assumption.into()],
        source: tool("rests_on"),
    };
    s.rests_on(opts).await.expect("rests_on")
}

/// Rows a read query matches.
pub async fn rows(db: &Database, tql: &str) -> usize {
    let outcome = db.query(tql, QueryOpts::default()).await.expect("query");
    match outcome.payload {
        QueryPayload::Rows { rows } => rows.len(),
        QueryPayload::Documents { documents } => documents.len(),
        QueryPayload::Ok => 0,
    }
}

/// Whether belief `id` holds now, as its owner reads it.
pub async fn holds(s: &MemSession, id: &str) -> bool {
    let card = s.database().belief_card(id).await.expect("card").card;
    card.row.holds_now
}

/// The field an invalid input was refused on.
pub fn refused_field(e: RuntimeError) -> String {
    let env = e.to_envelope();
    assert_eq!(env.code, gecko_runtime::ErrorCode::InvalidInput, "{env:?}");
    env.field.unwrap_or_else(|| panic!("no field: {e:?}"))
}

/// The envelope with the id it names replaced, so envelopes for different ids compare.
pub fn shape(envelope: ErrorEnvelope, id: &str) -> String {
    serde_json::to_string(&envelope)
        .unwrap()
        .replace(id, "<id>")
}

/// A database that holds the memory of the earlier schema and nothing else.
pub async fn earlier_memory(prefix: &str) -> (String, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let mut router = shared().router(&name);
    router.ensure_database().await.expect("a database");
    let core = gecko_engine::db::CORE_SCHEMA;
    router.apply_schema(core).await.expect("the core schema");
    let earlier =
        include_str!("../../../core/gecko-ledger-import/tests/fixtures/earlier_memory.tql");
    let applied = router.apply_schema(earlier).await;
    applied.expect("the earlier memory's schema");
    (name, cleanup)
}

/// The schema of database `name` as the server prints it.
pub async fn schema_of(name: &str) -> String {
    let schema = shared().router(name).database_schema().await;
    schema.expect("a schema")
}

/// A store on database `name`.
pub async fn store(name: &str) -> RouterGraphStore {
    let handle = shared()
        .router(name)
        .graph_handle()
        .await
        .expect("a handle");
    RouterGraphStore::from_handle(handle)
}

/// The stub, taken at its word: the same text is as similar as can be to itself.
pub struct Meaning(pub StubEmbedder);

impl Embedder for Meaning {
    fn model_id(&self) -> &str {
        "meaning"
    }

    fn dim(&self) -> usize {
        self.0.dim()
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_query(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_document(text)
    }
}
