//! The shared harness: a throwaway-database fixture, draft builders, recall doubles, and graph readers.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::StreamExt;
use tokio::sync::Mutex;

use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::db::{RouterGraphStore, run_graph_writes};
use gecko_extension_api::GeckoExtension;
use gecko_extension_api::{
    ActorId, BeliefDraft, ConceptId, ContextBudget, DateTime, DerivationMethod, Embedder,
    Entrenchment, EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter, FilterMeta,
    MemId, ProvenanceSource, RecallQuery, RunContext, SemanticIndex, SupersedeMode, Visibility,
};
use mem_gecko::MemWriter;
use ulid::Ulid;

use crate::{common, provenance};

const CORE_SCHEMA: &str = include_str!("../../../gecko-engine/schema/core_schema.tql");

/// A test harness: a shared router (schema applied) + the mem writer over it.
pub(crate) struct Fixture {
    pub(crate) shared: Arc<Mutex<TypeDbRouter>>,
    pub(crate) name: String,
}

impl Fixture {
    pub(crate) async fn new() -> Self {
        Self::named(format!(
            "a3test_{}",
            Ulid::generate().to_string().to_lowercase()
        ))
        .await
    }

    /// A fixture on the database `name`, created with core and mem schema.
    pub(crate) async fn named(name: String) -> Self {
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        router
            .apply_schema(CORE_SCHEMA)
            .await
            .expect("core schema applies");
        router
            .apply_schema(mem_gecko::MemGecko::new().schema())
            .await
            .expect("mem substrate schema applies");
        Fixture {
            shared: Arc::new(Mutex::new(router)),
            name,
        }
    }

    pub(crate) fn writer(
        &self,
        embedder: Option<Arc<dyn Embedder>>,
        index: Option<Arc<dyn SemanticIndex>>,
    ) -> MemWriter {
        let store = Arc::new(RouterGraphStore::new(self.shared.clone()));
        MemWriter::new(store, embedder, index)
    }

    /// Low-level fetch (bypasses the writer) for verifying stored graph state.
    pub(crate) async fn raw_fetch(&self, tql: &str) -> Vec<serde_json::Value> {
        let mut router = self.shared.lock().await;
        let tx = router.begin_read().await.expect("read tx");
        let answer = tx.query(tql).await.expect("read query");
        let mut out = Vec::new();
        if answer.is_document_stream() {
            let mut stream = answer.into_documents();
            while let Some(Ok(doc)) = stream.next().await {
                out.push(serde_json::from_str(&doc.into_json().to_string()).unwrap());
            }
        }
        out
    }

    /// Low-level write (bypasses the writer) for seeding fixtures the writer
    /// itself does not mint (e.g. retrieval-events, which are seeded directly).
    pub(crate) async fn raw_write(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        tx.commit().await.expect("commit");
    }

    /// Low-level write of raw memory items, each given its ownership and
    /// source-link by [`provenance::seed_provenance`] in the same transaction.
    pub(crate) async fn raw_seed(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        run_graph_writes(&tx, &provenance::seed_provenance())
            .await
            .expect("seed provenance");
        tx.commit().await.expect("commit");
    }

    pub(crate) async fn drop_db(&self) {
        let mut router = self.shared.lock().await;
        common::drop_db_with_retry(&mut router, &self.name).await;
    }
}

pub(crate) fn dt(s: &str) -> DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

pub(crate) fn ctx_at(actor: &str, at: DateTime) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, at)
}

pub(crate) fn belief(text: &str, conf: f64) -> BeliefDraft {
    BeliefDraft {
        text: text.to_string(),
        visibility: None,
        confidence: Some(conf),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}

/// A belief draft with an explicit visibility scope, for gate-visibility tests.
pub(crate) fn belief_vis(text: &str, conf: f64, vis: Visibility) -> BeliefDraft {
    BeliefDraft {
        visibility: Some(vis),
        ..belief(text, conf)
    }
}

/// A belief draft with an explicit entrenchment tier, for supersede-guard tests.
pub(crate) fn belief_ent(text: &str, conf: f64, ent: Entrenchment) -> BeliefDraft {
    BeliefDraft {
        entrenchment: Some(ent),
        ..belief(text, conf)
    }
}

// ── Test doubles for recall ──────────────────────────────────────────────────

pub(crate) struct StubEmbedder;
impl Embedder for StubEmbedder {
    fn model_id(&self) -> &str {
        "stub"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
}

/// A stub index that returns a FIXED candidate list (whatever ids the test seeds,
/// including deliberately-gateable ones) and records whether `query` was called.
/// Verifies that gating is applied after ANN retrieval.
pub(crate) struct StubIndex {
    candidates: Vec<(ConceptId, f32)>,
    pub(crate) queried: AtomicBool,
}
impl StubIndex {
    pub(crate) fn with(candidates: Vec<(ConceptId, f32)>) -> Arc<Self> {
        Arc::new(Self {
            candidates,
            queried: AtomicBool::new(false),
        })
    }
}
impl SemanticIndex for StubIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn query(
        &self,
        _v: &[f32],
        _k: usize,
        _p: &FilterMeta,
    ) -> Result<Vec<(ConceptId, f32)>, EpistemicError> {
        self.queried.store(true, Ordering::SeqCst);
        Ok(self.candidates.clone())
    }
    fn model_id(&self) -> &str {
        "stub"
    }
}

/// Asserts `text` for `owner` at `at` and returns its id.
pub(crate) async fn assert_at(w: &MemWriter, owner: &str, at: &str, text: &str) -> MemId {
    w.assert_belief(
        &ctx_at(owner, dt(at)),
        belief(text, 0.8),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

pub(crate) fn storage_msg(err: EpistemicError) -> String {
    match err {
        EpistemicError::Storage(msg) => msg,
        other => panic!("expected Storage, got {other:?}"),
    }
}

/// The supersession edges recorded on belief `id`.
pub(crate) async fn supersessions_of(fx: &Fixture, id: &MemId) -> usize {
    fx.raw_fetch(&format!(
        r#"match $o isa belief, has concept-id "{}";
             $s isa supersession, links (superseded: $o);
           fetch {{ "k": "x" }};"#,
        id.0
    ))
    .await
    .len()
}

/// The belief-state of belief `id`.
pub(crate) async fn belief_state(fx: &Fixture, id: &MemId) -> String {
    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s; fetch {{ "s": $s }};"#,
            id.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["s"].as_str().unwrap().to_string()
}

/// Has `actor` write one episode at `at`, so its `agent` node exists.
pub(crate) async fn observe_as(w: &MemWriter, actor: &str, at: DateTime) {
    w.observe(
        &ctx_at(actor, at),
        EpisodeDraft {
            text: format!("{actor} was here"),
            event_time: at,
            ingest_time: at,
        },
    )
    .await
    .expect("observe commits");
}

/// An as-of recall by `actor` at `run_at`, asking for the state at `as_of`.
pub(crate) async fn recall_as_of(
    w: &MemWriter,
    actor: &str,
    run_at: DateTime,
    as_of: DateTime,
    max_chunks: usize,
) -> Vec<MemId> {
    w.recall(
        &ctx_at(actor, run_at),
        RecallQuery {
            text: String::new(),
            as_of: Some(as_of),
            known_at: None,
        },
        ContextBudget { max_chunks },
    )
    .await
    .expect("as-of recall")
    .into_iter()
    .map(|c| c.id)
    .collect()
}

/// The `retraction` edges on belief `id`: retractor agent-id, run-id and created-at.
pub(crate) async fn retractions_of(fx: &Fixture, id: &MemId) -> Vec<serde_json::Value> {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $r isa retraction, links (retracted: $b, retractor: $ag, run: $run);
             $ag has agent-id $aid; $run has run-id $rid; $r has created-at $ca;
           fetch {{ "aid": $aid, "rid": $rid, "ca": $ca }};"#,
        id.0
    ))
    .await
}

/// The `rests-on` edges resting on `id`: declarer agent-id, run-id and created-at.
pub(crate) async fn rests_on_edges(fx: &Fixture, id: &MemId) -> Vec<serde_json::Value> {
    fx.raw_fetch(&format!(
        r#"match $r has concept-id "{}";
             $e isa rests-on, links (resting: $r, declarer: $ag, run: $run);
             $ag has agent-id $aid; $run has run-id $rid; $e has created-at $ca;
           fetch {{ "aid": $aid, "rid": $rid, "ca": $ca }};"#,
        id.0
    ))
    .await
}

/// A `belief-validity` row: (valid-from, valid-to, recorded-from, recorded-to).
pub(crate) type ValidityRow = (DateTime, Option<DateTime>, DateTime, Option<DateTime>);

/// A fetched graph datetime as a UTC instant.
pub(crate) fn graph_dt(v: &serde_json::Value) -> DateTime {
    let text = v.as_str().unwrap_or_else(|| panic!("a datetime: {v}"));
    chrono::NaiveDateTime::parse_from_str(text.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f")
        .unwrap_or_else(|e| panic!("a datetime `{text}`: {e}"))
        .and_utc()
}

/// A fetched optional graph datetime: `None` when the attribute is absent.
fn graph_dt_opt(v: &serde_json::Value) -> Option<DateTime> {
    (!v.is_null()).then(|| graph_dt(v))
}

/// A fetched `belief-validity` row.
fn validity_row(d: &serde_json::Value) -> ValidityRow {
    (
        graph_dt(&d["vf"]),
        graph_dt_opt(&d["vt"]),
        graph_dt(&d["rf"]),
        graph_dt_opt(&d["rt"]),
    )
}

/// Every `belief-validity` row of belief `id`, sorted.
pub(crate) async fn validity_rows(fx: &Fixture, id: &MemId) -> Vec<ValidityRow> {
    let docs = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $v isa belief-validity, links (subject: $b);
               fetch {{ "vf": $v.valid-from, "vt": $v.valid-to,
                        "rf": $v.recorded-from, "rt": $v.recorded-to }};"#,
            id.0
        ))
        .await;
    let mut rows: Vec<ValidityRow> = docs.iter().map(validity_row).collect();
    rows.sort();
    rows
}

/// Every `belief-validity` row in the database with its belief's concept-id, sorted.
pub(crate) async fn all_validity_rows(fx: &Fixture) -> Vec<(String, ValidityRow)> {
    let docs = fx
        .raw_fetch(
            r#"match $v isa belief-validity, links (subject: $b); $b has concept-id $id;
               fetch { "id": $id, "vf": $v.valid-from, "vt": $v.valid-to,
                       "rf": $v.recorded-from, "rt": $v.recorded-to };"#,
        )
        .await;
    let mut rows: Vec<(String, ValidityRow)> = docs
        .iter()
        .map(|d| (d["id"].as_str().unwrap().to_string(), validity_row(d)))
        .collect();
    rows.sort();
    rows
}

/// A TypeQL datetime literal for `t`.
pub(crate) fn tql_dt(t: DateTime) -> String {
    t.naive_utc().format("%Y-%m-%dT%H:%M:%S%.f").to_string()
}

/// The concept-ids of the beliefs a query binding `$b` returns, sorted.
pub(crate) async fn belief_ids(fx: &Fixture, query: &str) -> Vec<String> {
    let mut ids: Vec<String> = fx
        .raw_fetch(&format!(
            r#"{query} $b has concept-id $id; fetch {{ "id": $id }};"#
        ))
        .await
        .iter()
        .map(|d| d["id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids
}

impl Fixture {
    /// A writer whose writes are stamped by a fresh stamper over a clock fixed at
    /// `at`, so its first write is stamped exactly `at`.
    pub(crate) async fn writer_stamping_at(&self, at: DateTime) -> MemWriter {
        let handle = self
            .shared
            .lock()
            .await
            .graph_handle()
            .await
            .expect("graph handle")
            .with_clock(Arc::new(gecko_engine::db::write_stamp::FixedClock(at)));
        MemWriter::new(Arc::new(RouterGraphStore::from_handle(handle)), None, None)
    }
}

/// An episode observed at `at`, for evidence.
async fn observe_at(w: &MemWriter, owner: &str, at: DateTime, text: &str) -> MemId {
    w.observe(
        &ctx_at(owner, at),
        EpisodeDraft {
            text: text.to_string(),
            event_time: at,
            ingest_time: at,
        },
    )
    .await
    .unwrap()
}

/// The late world change of design §1.2: B1 is asserted on Jan 1 with evidence, and
/// on Mar 15 the world is learned to have changed on Feb 15. Returns B1, B2 and
/// B1's evidence.
pub(crate) async fn late_world_change(fx: &Fixture) -> (MemId, MemId, MemId) {
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_stamping_at(jan1).await;
    let ep = observe_at(&w, "agent-1", jan1, "scan shows host x internal").await;
    let b1 = w
        .assert_belief(
            &ctx_at("agent-1", jan1),
            belief("host x is internal", 0.8),
            std::slice::from_ref(&ep),
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b2 = fx
        .writer_stamping_at(dt("2026-03-15T00:00:00Z"))
        .await
        .supersede(
            &ctx_at("agent-1", dt("2026-02-15T00:00:00Z")),
            b1.clone(),
            belief("host x is internet-facing", 0.8),
            "exposed since feb 15",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    (b1, b2, ep)
}

/// The `recorded-to` values on belief `id`'s closed rows.
pub(crate) async fn closed_at(fx: &Fixture, id: &MemId) -> Vec<DateTime> {
    validity_rows(fx, id)
        .await
        .iter()
        .filter_map(|r| r.3)
        .collect()
}

/// Closes belief `id`'s currently believed rows at system time `at` and appends
/// `rows` (valid-from, valid-to) recorded from `at`, as a raw write.
pub(crate) async fn rewrite_rows(
    fx: &Fixture,
    id: &MemId,
    at: &str,
    rows: &[(&str, Option<&str>)],
) {
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $v isa belief-validity, links (subject: $b); not {{ $v has recorded-to $rt; }};
           update $v has recorded-to {at};"#,
        id.0
    ))
    .await;
    for (vf, vt) in rows {
        let to = vt
            .map(|t| format!(", has valid-to {t}"))
            .unwrap_or_default();
        fx.raw_write(&format!(
            r#"match $b isa belief, has concept-id "{}";
               insert belief-validity (subject: $b), has valid-from {vf}{to},
                      has recorded-from {at};"#,
            id.0
        ))
        .await;
    }
}

/// Agent `owner` asserts a shared belief at Jan 1 and supersedes it on Feb 1 with a
/// shared successor. Returns the superseded belief and its successor.
pub(crate) async fn superseded_shared(w: &MemWriter, owner: &str) -> (MemId, MemId) {
    let old = w
        .assert_belief(
            &ctx_at(owner, dt("2026-01-01T00:00:00Z")),
            belief_vis("first shared view", 0.8, Visibility::Shared),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let successor = w
        .supersede(
            &ctx_at(owner, dt("2026-02-01T00:00:00Z")),
            old.clone(),
            belief_vis("second shared view", 0.8, Visibility::Shared),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    (old, successor)
}

/// The `agent` nodes whose agent-id is `actor`.
pub(crate) async fn agents_named(fx: &Fixture, actor: &str) -> Vec<serde_json::Value> {
    fx.raw_fetch(&format!(
        r#"match $a isa agent, has agent-id "{actor}"; fetch {{ "a": $a.agent-id }};"#
    ))
    .await
}

/// The visibility on belief `id`'s ownership, or `""` when it has none.
pub(crate) async fn visibility_of(fx: &Fixture, id: &MemId) -> String {
    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $o isa ownership, links (owned: $b), has visibility $v;
               fetch {{ "v": $v }};"#,
            id.0
        ))
        .await;
    rows.first()
        .and_then(|r| r["v"].as_str())
        .unwrap_or("")
        .to_string()
}

/// The number of beliefs in the database.
pub(crate) async fn belief_count(fx: &Fixture) -> usize {
    fx.raw_fetch(r#"match $b isa belief; fetch { "k": "x" };"#)
        .await
        .len()
}

/// A draft that names no visibility, so the writer picks it.
pub(crate) fn belief_unscoped(text: &str, conf: f64) -> BeliefDraft {
    BeliefDraft {
        visibility: None,
        ..belief(text, conf)
    }
}

/// Turns belief `id`'s ownership private by hand. The writer never gives a team or
/// shared belief a private successor, so a test of how reads hide one builds it so.
pub(crate) async fn make_private(fx: &Fixture, id: &MemId) {
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $o isa ownership, links (owned: $b);
           update $o has visibility "private";"#,
        id.0
    ))
    .await;
}
