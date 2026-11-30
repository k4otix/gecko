//! Writer/reader acceptance tests (live TypeDB).
//!
//! These drive the **real** [`MemWriter`] over a [`RouterGraphStore`] against a
//! live server (`localhost:1729`, admin/password): every write is a real TypeDB
//! write; every read invokes the persisted substrate functions. Each test
//! provisions its own throwaway database, applies core + mem schema, and drops it.
//! The real `gecko` database is never touched.
//!
//! Requires a running TypeDB service (CI provides one).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::StreamExt;
use tokio::sync::Mutex;

use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::db::surface::{
    BeliefTierFingerprint, BeliefTierMeasure, belief_tier_fingerprint, belief_tier_surface,
};
use gecko_engine::db::{RouterGraphStore, run_graph_writes};
use gecko_extension_api::GeckoExtension;
use gecko_extension_api::{
    ActorId, BeliefDraft, ConceptId, ContextBudget, DateTime, DerivationMethod, Embedder,
    Entrenchment, EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter, FilterMeta,
    MemId, ProvenanceSource, RecallQuery, RunContext, SemanticIndex, SupersedeMode, Visibility,
};
use mem_gecko::MemWriter;
use ulid::Ulid;

mod common;
#[path = "common/provenance.rs"]
mod provenance;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");

/// A test harness: a shared router (schema applied) + the mem writer over it.
struct Fixture {
    shared: Arc<Mutex<TypeDbRouter>>,
    name: String,
}

impl Fixture {
    async fn new() -> Self {
        let name = format!("a3test_{}", Ulid::generate().to_string().to_lowercase());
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

    fn writer(
        &self,
        embedder: Option<Arc<dyn Embedder>>,
        index: Option<Arc<dyn SemanticIndex>>,
    ) -> MemWriter {
        let store = Arc::new(RouterGraphStore::new(self.shared.clone()));
        MemWriter::new(store, embedder, index)
    }

    /// Low-level fetch (bypasses the writer) for verifying stored graph state.
    async fn raw_fetch(&self, tql: &str) -> Vec<serde_json::Value> {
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
    async fn raw_write(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        tx.commit().await.expect("commit");
    }

    /// Low-level write of raw memory items, each given its ownership and
    /// source-link by [`provenance::seed_provenance`] in the same transaction.
    async fn raw_seed(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        run_graph_writes(&tx, &provenance::seed_provenance())
            .await
            .expect("seed provenance");
        tx.commit().await.expect("commit");
    }

    async fn drop_db(&self) {
        let mut router = self.shared.lock().await;
        common::drop_db_with_retry(&mut router, &self.name).await;
    }
}

fn dt(s: &str) -> DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

fn ctx_at(actor: &str, at: DateTime) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, at)
}

fn belief(text: &str, owner: &str, conf: f64) -> BeliefDraft {
    BeliefDraft {
        text: text.to_string(),
        owner: ActorId::new(owner),
        visibility: Visibility::Private,
        confidence: Some(conf),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}

/// A belief draft with an explicit visibility scope, for gate-visibility tests.
fn belief_vis(text: &str, owner: &str, conf: f64, vis: Visibility) -> BeliefDraft {
    BeliefDraft {
        visibility: vis,
        ..belief(text, owner, conf)
    }
}

/// A belief draft with an explicit entrenchment tier, for supersede-guard tests.
fn belief_ent(text: &str, owner: &str, conf: f64, ent: Entrenchment) -> BeliefDraft {
    BeliefDraft {
        entrenchment: Some(ent),
        ..belief(text, owner, conf)
    }
}

// ── Test doubles for recall ──────────────────────────────────────────────────

struct StubEmbedder;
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
struct StubIndex {
    candidates: Vec<(ConceptId, f32)>,
    queried: AtomicBool,
}
impl StubIndex {
    fn with(candidates: Vec<(ConceptId, f32)>) -> Arc<Self> {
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

// ─────────────────────────────────────────────────────────────────────────────
// Writer level: provenance is host-mediated + run-stamped.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn provenance_stamp_roundtrips_run_id_and_source() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // observe → episode stamped with the run's run_id + both bitemporal times.
    let ep_id = w
        .observe(
            &ctx,
            EpisodeDraft {
                text: "saw the host beacon".into(),
                event_time: dt("2026-01-01T00:00:00Z"),
                ingest_time: dt("2026-01-01T00:05:00Z"),
            },
        )
        .await
        .expect("observe commits");

    let stamp = fx
        .raw_fetch(&format!(
            r#"match
                 $ep isa episode, has concept-id "{}";
                 source-link (memory: $ep, origin: $run), has origin-kind $k;
                 $run isa doc-run, has run-id $rid;
               fetch {{ "rid": $rid, "kind": $k }};"#,
            ep_id.0
        ))
        .await;
    assert_eq!(
        stamp.len(),
        1,
        "episode carries a source-link → doc-run stamp"
    );
    assert_eq!(
        stamp[0]["rid"],
        ctx.run_id.to_string(),
        "run_id matches the RunContext"
    );
    assert_eq!(stamp[0]["kind"], "manual");

    // both event-time and ingest-time present (invariant 6).
    let times = fx
        .raw_fetch(&format!(
            r#"match $ep isa episode, has concept-id "{}", has event-time $et, has ingest-time $it;
               fetch {{ "et": $et, "it": $it }};"#,
            ep_id.0
        ))
        .await;
    assert_eq!(
        times.len(),
        1,
        "episode has BOTH event-time and ingest-time"
    );

    // assert_belief → same source-link → run-id → source path.
    let bel_id = w
        .assert_belief(
            &ctx,
            belief("the host is compromised", "agent-1", 0.8),
            std::slice::from_ref(&ep_id),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("assert commits");

    let bp = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 source-link (memory: $b, origin: $run), has origin-kind $k;
                 $run isa doc-run, has run-id $rid;
               fetch {{ "rid": $rid, "kind": $k }};"#,
            bel_id.0
        ))
        .await;
    assert_eq!(bp.len(), 1);
    assert_eq!(bp[0]["rid"], ctx.run_id.to_string());
    assert_eq!(bp[0]["kind"], "manual");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// derivation-chain walks evidence but NEVER the retrieval ledger (invariant 8).
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn derivation_chain_never_touches_the_retrieval_ledger() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let ev = w
        .observe(
            &ctx,
            EpisodeDraft {
                text: "evidence episode".into(),
                event_time: dt("2026-01-01T00:00:00Z"),
                ingest_time: dt("2026-01-01T00:00:00Z"),
            },
        )
        .await
        .unwrap();

    let bel = w
        .assert_belief(
            &ctx,
            belief("synthesized claim", "agent-1", 0.6),
            std::slice::from_ref(&ev),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();

    // Seed a retrieval-event + informs-synthesis edge (the OTHER ledger).
    fx.raw_seed(&format!(
        r#"match $b isa belief, has concept-id "{}";
           insert
             $re isa retrieval-event, has concept-id "mem/ep/re1",
                 has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00,
                 has retrieval-method "semantic", has candidate-count 3;
             informs-synthesis (retrieval: $re, synthesized: $b);"#,
        bel.0
    ))
    .await;

    let chain = w.derivation_chain(bel.clone()).await.unwrap();
    assert!(
        chain.contains(&ev),
        "derivation-chain includes the evidence episode"
    );
    assert!(
        !chain.contains(&MemId::new("mem/ep/re1")),
        "derivation-chain must NOT include the retrieval-event (two ledgers, never crossed)"
    );

    // The retrieval ledger is walked by its OWN function.
    let prov = w.retrieval_provenance_of(&bel).await.unwrap();
    assert_eq!(prov, vec![MemId::new("mem/ep/re1")]);

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// blast-radius is transitive over rests-on ∪ derivation.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn blast_radius_propagates_transitively() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("assumption", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("resting belief", "agent-1", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.rests_on(&ctx, b.clone(), std::slice::from_ref(&a))
        .await
        .unwrap();
    // b2 is derived FROM b (b is its evidence/source).
    let b2 = w
        .assert_belief(
            &ctx,
            belief("downstream belief", "agent-1", 0.5),
            std::slice::from_ref(&b),
            DerivationMethod::TypeJoin,
        )
        .await
        .unwrap();

    let radius = w.blast_radius(a).await.unwrap();
    assert!(
        radius.contains(&b),
        "retracting the assumption blasts the resting belief"
    );
    assert!(
        radius.contains(&b2),
        "…and transitively its downstream derivation"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn blast_radius_of_a_leaf_belief_is_empty() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let leaf = w
        .assert_belief(
            &ctx,
            belief("nothing depends on this", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    assert_eq!(w.blast_radius(leaf).await.unwrap(), Vec::<MemId>::new());

    fx.drop_db().await;
}

#[tokio::test]
async fn blast_radius_terminates_on_a_rests_on_cycle() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("cycle a", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("cycle b", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.rests_on(&ctx, a.clone(), std::slice::from_ref(&b))
        .await
        .unwrap();
    w.rests_on(&ctx, b.clone(), std::slice::from_ref(&a))
        .await
        .unwrap();

    // The function itself yields each member once, before the reader dedups.
    let rows = fx
        .raw_fetch(&format!(
            r#"match
                 $a isa memory-item, has concept-id "{}";
                 let $m in blast-radius($a);
                 $m has concept-id $c;
               fetch {{ "c": $c }};"#,
            a.as_str()
        ))
        .await;
    assert_eq!(
        rows.len(),
        2,
        "blast-radius yields each member once: {rows:?}"
    );

    let mut radius = w.blast_radius(a.clone()).await.unwrap();
    assert_eq!(radius.len(), 2, "each cycle member once: {radius:?}");
    radius.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(radius, want);

    fx.drop_db().await;
}

#[tokio::test]
async fn blast_radius_follows_a_derivation_chain() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("chain root", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("chain middle", "agent-1", 0.8),
            std::slice::from_ref(&a),
            DerivationMethod::TypeJoin,
        )
        .await
        .unwrap();
    let c = w
        .assert_belief(
            &ctx,
            belief("chain tip", "agent-1", 0.7),
            std::slice::from_ref(&b),
            DerivationMethod::TypeJoin,
        )
        .await
        .unwrap();

    let radius: BTreeSet<MemId> = w.blast_radius(a).await.unwrap().into_iter().collect();
    assert_eq!(radius, BTreeSet::from([b, c]));

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// believed-at is the temporal path (never the index).
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn believed_at_returns_the_as_of_set() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);

    let b1 = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("early belief", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b2 = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            belief("later belief", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    let feb = w
        .believed_at(&ctx, dt("2026-02-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(
        feb.contains(&b1) && !feb.contains(&b2),
        "as-of Feb: only the early belief"
    );

    let apr = w
        .believed_at(&ctx, dt("2026-04-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(
        apr.contains(&b1) && apr.contains(&b2),
        "as-of Apr: both beliefs"
    );

    fx.drop_db().await;
}

/// A supersede closes the old belief's validity window, so as-of reads before it see
/// the old belief and as-of reads after it see only its successor.
#[tokio::test]
async fn believed_at_reads_across_a_supersede() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("first view", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let new = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            belief("revised view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    let feb = w
        .believed_at(&ctx, dt("2026-02-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        feb,
        vec![old.clone()],
        "before the supersede: only the old belief"
    );
    let apr = w
        .believed_at(&ctx, dt("2026-04-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        apr,
        vec![new.clone()],
        "after the supersede: only its successor"
    );
    let at = w
        .believed_at(&ctx, dt("2026-03-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        at,
        vec![new],
        "at the supersede instant: the successor, half-open window"
    );

    fx.drop_db().await;
}

/// Asserts `text` for `owner` at `at` and returns its id.
async fn assert_at(w: &MemWriter, owner: &str, at: &str, text: &str) -> MemId {
    w.assert_belief(
        &ctx_at(owner, dt(at)),
        belief(text, owner, 0.8),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

/// A world change inside a window that already ends later truncates that window at
/// `eff` and keeps the committed row on system time.
#[tokio::test]
async fn a_world_change_inside_a_closed_window_truncates_it_at_eff() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "ends late").await;
    rewrite_rows(
        &fx,
        &old,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-12-01T00:00:00"))],
    )
    .await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    fx.writer_stamping_at(mar1)
        .await
        .supersede(
            &ctx_at("agent-1", mar1),
            old.clone(),
            belief("sooner", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let (jan1, jan2, dec1) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-01-02T00:00:00Z"),
        dt("2026-12-01T00:00:00Z"),
    );
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![
            (jan1, None, jan1, Some(jan2)),
            (jan1, Some(mar1), mar1, None),
            (jan1, Some(dec1), jan2, Some(mar1)),
        ]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_refused_supersede_leaves_the_old_intervals_untouched() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);

    // Out of scope: another agent's private belief keeps its open interval.
    let theirs = assert_at(&w, "agent-2", "2026-01-01T00:00:00Z", "theirs").await;
    let before = validity_rows(&fx, &theirs).await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        theirs.clone(),
        belief("mine", "agent-1", 0.8),
        "takeover",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect_err("another agent's private belief cannot be superseded");
    assert_eq!(validity_rows(&fx, &theirs).await, before);
    assert!(before.iter().all(|r| r.3.is_none()), "{before:?}");

    // Superseded twice: the refused second attempt changes nothing.
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        old.clone(),
        belief("second", "agent-1", 0.8),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let before = validity_rows(&fx, &old).await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        old.clone(),
        belief("third", "agent-1", 0.8),
        "again",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect_err("a superseded belief cannot be superseded again");
    assert_eq!(validity_rows(&fx, &old).await, before);

    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_chain_gives_the_middle_belief_its_window() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "a").await;
    let b = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            a.clone(),
            belief("b", "agent-1", 0.8),
            "to b",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let c = w
        .supersede(
            &ctx_at("agent-1", dt("2026-05-01T00:00:00Z")),
            b.clone(),
            belief("c", "agent-1", 0.8),
            "to c",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-12-01T00:00:00Z"));
    for (at, want) in [
        ("2026-02-01T00:00:00Z", &a),
        ("2026-03-01T00:00:00Z", &b),
        ("2026-04-01T00:00:00Z", &b),
        ("2026-05-01T00:00:00Z", &c),
        ("2026-06-01T00:00:00Z", &c),
    ] {
        let got = w.believed_at(&ctx, dt(at)).await.unwrap();
        assert_eq!(got, vec![want.clone()], "as of {at}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_reads_across_a_supersede() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first view").await;
    let new = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            belief("revised view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let run = dt("2026-06-01T00:00:00Z");
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-02-01T00:00:00Z"), 5).await,
        vec![old]
    );
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-03-01T00:00:00Z"), 5).await,
        vec![new.clone()]
    );
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-04-01T00:00:00Z"), 5).await,
        vec![new]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_hides_another_agents_private_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-b", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(
        !got.contains(&private),
        "another agent's private belief must not appear in believed_at: {got:?}"
    );
    let own = w
        .believed_at(
            &ctx_at("agent-a", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(
        own.contains(&private),
        "the owner sees its private belief: {own:?}"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_lists_newest_valid_from_first() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let older = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("the older belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let newer = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-03-01T00:00:00Z")),
            belief_vis("the newer belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-a", dt("2026-06-01T00:00:00Z")),
            dt("2026-04-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert_eq!(got, vec![newer, older]);

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_returns_a_team_belief_to_another_agent() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's team belief", "agent-a", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-b", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert_eq!(got, vec![team], "a team belief is visible to another agent");

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_for_an_actor_with_no_history_is_empty() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    w.assert_belief(
        &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
        belief_vis("a's shared belief", "agent-a", 0.8, Visibility::Shared),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-never-wrote", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(got.is_empty(), "{got:?}");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// gate excludes a superseded belief; is-superseded agrees; supersession lineage.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_and_is_superseded_exclude_superseded_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-02T00:00:00Z");

    let old = w
        .assert_belief(
            &ctx,
            belief("old view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let new = w
        .supersede(
            &ctx,
            old.clone(),
            belief("revised view", "agent-1", 0.9),
            "new evidence",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    assert!(w.is_superseded(&old).await.unwrap(), "old is superseded");
    assert!(!w.is_superseded(&new).await.unwrap(), "new is not");
    assert!(
        !w.gate(&old, &ActorId::new("agent-1"), now).await.unwrap(),
        "gate excludes superseded old"
    );
    assert!(
        w.gate(&new, &ActorId::new("agent-1"), now).await.unwrap(),
        "gate admits the new belief"
    );
    // scope: another actor does not own it → gate false.
    assert!(
        !w.gate(&new, &ActorId::new("other"), now).await.unwrap(),
        "gate enforces ownership scope"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// gate composes VISIBILITY, not owner-only scoping. A team/shared belief owned
// by a DIFFERENT agent is reachable; a private belief owned by another agent is not.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_composes_visibility_across_owners() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let now = dt("2026-01-02T00:00:00Z");
    // The graph owner is the ctx actor (see `insert_belief_ops`), so beliefs written
    // under `owner_ctx` are owned by "owner-agent".
    let owner_ctx = ctx_at("owner-agent", dt("2026-01-01T00:00:00Z"));
    let other = ActorId::new("other-agent");
    // The querying agent must exist as a node (the `gate` wrapper matches `$ag isa
    // agent`); in a live run the actor always exists. Seed it for this fixture.
    fx.raw_write(r#"insert $a isa agent, has agent-id "other-agent";"#)
        .await;

    // TEAM-visibility belief owned by owner-agent ⇒ visible to a DIFFERENT agent.
    let team = w
        .assert_belief(
            &owner_ctx,
            belief_vis("team belief", "owner-agent", 0.7, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        w.gate(&team, &other, now).await.unwrap(),
        "a team-visibility belief passes gate for a non-owner (composes visibility)"
    );

    // SHARED-visibility belief owned by owner-agent ⇒ likewise visible.
    let shared = w
        .assert_belief(
            &owner_ctx,
            belief_vis("shared belief", "owner-agent", 0.7, Visibility::Shared),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        w.gate(&shared, &other, now).await.unwrap(),
        "a shared-visibility belief passes gate for a non-owner"
    );

    // PRIVATE belief owned by owner-agent ⇒ NOT visible to a different agent…
    let private = w
        .assert_belief(
            &owner_ctx,
            belief_vis("private belief", "owner-agent", 0.7, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        !w.gate(&private, &other, now).await.unwrap(),
        "a private belief owned by another agent is gated OUT"
    );
    // …but IS visible to its own owner.
    assert!(
        w.gate(&private, &ActorId::new("owner-agent"), now)
            .await
            .unwrap(),
        "a private belief passes gate for its owner"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A superseded OR expired (interval ends before now) belief always fails gate,
// regardless of visibility/ownership.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_excludes_superseded_and_expired_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-03T00:00:00Z");
    let agent = ActorId::new("agent-1");

    // Superseded belief fails gate even for its owner.
    let old = w
        .assert_belief(
            &ctx,
            belief("old view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.supersede(
        &ctx,
        old.clone(),
        belief("new view", "agent-1", 0.9),
        "moved on",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    assert!(
        !w.gate(&old, &agent, now).await.unwrap(),
        "a superseded belief fails gate"
    );

    // Expired belief (its interval ends before now) fails gate.
    let expiring = w
        .assert_belief(
            &ctx,
            belief("time-boxed view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    rewrite_rows(
        &fx,
        &expiring,
        "2026-01-01T00:00:01",
        &[("2026-01-01T00:00:00", Some("2026-01-02T00:00:00"))],
    )
    .await;
    assert!(
        !w.gate(&expiring, &agent, now).await.unwrap(),
        "an expired belief (its interval ends before now) fails gate"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// invariant-7 entrenchment guard — a lower-entrenchment belief is
// STRUCTURALLY forbidden from superseding a higher-entrenchment one (write NOTHING).
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_rejects_lower_entrenchment_and_leaves_graph_unchanged() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // A user-stated belief (HumanAssertion ⇒ entrenchment "user-stated").
    let held = w
        .assert_belief(
            &ctx,
            belief("firmly held view", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // An llm-synthesis (lowest-entrenchment) supersede is rejected with a typed error.
    let err = w
        .supersede(
            &ctx,
            held.clone(),
            belief_ent("cheap guess", "agent-1", 0.3, Entrenchment::Llm),
            "llm wants to overwrite",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a lower-entrenchment belief cannot supersede a higher one");
    assert!(matches!(err, EpistemicError::EntrenchmentViolation(_)));

    // The graph is UNCHANGED: the protected belief is still asserted…
    assert!(
        !w.is_superseded(&held).await.unwrap(),
        "the protected belief is NOT superseded"
    );
    // …no supersession lineage was written…
    let supers = fx
        .raw_fetch(r#"match $s isa supersession; fetch { "ca": $s.created-at };"#)
        .await;
    assert!(supers.is_empty(), "no supersession relation was written");
    // …and no new belief was minted (only the original remains).
    let beliefs = fx
        .raw_fetch(r#"match $b isa belief, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert_eq!(beliefs.len(), 1, "no new belief was minted");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Superseding a belief that does not exist errors and commits nothing: no orphan
// replacement belief is left behind.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_of_a_missing_belief_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let err = w
        .supersede(
            &ctx,
            MemId::new("mem/bel/does-not-exist"),
            belief("orphan replacement", "agent-1", 0.5),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("superseding a missing belief must fail");
    let EpistemicError::Storage(msg) = &err else {
        panic!("expected Storage, got {err:?}");
    };
    assert!(msg.contains("mem/bel/does-not-exist"), "{msg}");

    let orphans = fx
        .raw_fetch(
            r#"match $b isa belief, has title $t; $t == "orphan replacement"; fetch { "t": $t };"#,
        )
        .await;
    assert!(orphans.is_empty(), "no replacement belief was committed");

    fx.drop_db().await;
}

fn storage_msg(err: EpistemicError) -> String {
    match err {
        EpistemicError::Storage(msg) => msg,
        other => panic!("expected Storage, got {other:?}"),
    }
}

/// The supersession edges recorded on belief `id`.
async fn supersessions_of(fx: &Fixture, id: &MemId) -> usize {
    fx.raw_fetch(&format!(
        r#"match $o isa belief, has concept-id "{}";
             $s isa supersession, links (superseded: $o);
           fetch {{ "k": "x" }};"#,
        id.0
    ))
    .await
    .len()
}

// ─────────────────────────────────────────────────────────────────────────────
// Only a currently asserted belief can be superseded: a second supersede of the
// same belief is refused and forks nothing.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn superseding_an_already_superseded_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let a = w
        .assert_belief(
            &ctx,
            belief("belief a", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.supersede(
        &ctx,
        a.clone(),
        belief("belief b", "agent-1", 0.6),
        "r",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect("the first supersede succeeds");

    let msg = storage_msg(
        w.supersede(
            &ctx,
            a.clone(),
            belief("belief c", "agent-1", 0.7),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a superseded belief cannot be superseded again"),
    );
    for want in [
        a.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(supersessions_of(&fx, &a).await, 1, "no B/C fork exists");
    let c = fx
        .raw_fetch(r#"match $b isa belief, has title "belief c"; fetch { "k": "x" };"#)
        .await;
    assert!(c.is_empty(), "the refused replacement was not committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_a_retracted_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let a = w
        .assert_belief(
            &ctx,
            belief("retracted belief", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           update $b has belief-state "retracted";"#,
        a.0
    ))
    .await;

    let msg = storage_msg(
        w.supersede(
            &ctx,
            a.clone(),
            belief("replacement", "agent-1", 0.6),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a retracted belief cannot be superseded"),
    );
    assert!(msg.contains(&a.0), "{msg}");
    assert!(msg.contains("nothing was committed"), "{msg}");
    let state = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s; fetch {{ "s": $s }};"#,
            a.0
        ))
        .await;
    assert_eq!(state.len(), 1);
    assert_eq!(state[0]["s"], "retracted", "A stays retracted");
    assert_eq!(supersessions_of(&fx, &a).await, 0);

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A caller may only act on beliefs visible to it.
// ─────────────────────────────────────────────────────────────────────────────

/// The belief-state of belief `id`.
async fn belief_state(fx: &Fixture, id: &MemId) -> String {
    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s; fetch {{ "s": $s }};"#,
            id.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["s"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn superseding_another_agents_private_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief("b's replacement", "agent-b", 0.6),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("another agent's private belief cannot be superseded"),
    );
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    assert_eq!(supersessions_of(&fx, &private).await, 0);
    let replacement = fx
        .raw_fetch(r#"match $b isa belief, has title "b's replacement"; fetch { "k": "x" };"#)
        .await;
    assert!(replacement.is_empty(), "no replacement was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_another_agents_private_user_stated_belief_reports_not_visible_not_entrenchment()
 {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's firmly held view", "agent-a", 0.9, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let err = w
        .supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief_ent("b's cheap guess", "agent-b", 0.3, Entrenchment::Llm),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("another agent's private belief cannot be superseded");
    let msg = storage_msg(err);
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_a_team_belief_of_another_agent_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    w.supersede(
        &ctx_at("agent-b", at),
        team.clone(),
        belief("b's revision", "agent-b", 0.6),
        "r",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect("a team belief is visible to another agent and may be superseded");
    assert_eq!(belief_state(&fx, &team).await, "superseded");
    assert_eq!(supersessions_of(&fx, &team).await, 1);

    fx.drop_db().await;
}

#[tokio::test]
async fn contesting_another_agents_private_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let a = ctx_at("agent-a", at);
    let b = ctx_at("agent-b", at);
    let private = w
        .assert_belief(
            &a,
            belief_vis("a's private claim", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let own = w
        .assert_belief(
            &b,
            belief("b's own claim", "agent-b", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.contest(&b, &[own.clone(), private.clone()])
            .await
            .expect_err("another agent's private belief cannot be contested"),
    );
    for want in [
        private.0.as_str(),
        "visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let anomalies = fx
        .raw_fetch(r#"match $a isa anomaly, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert!(anomalies.is_empty(), "no anomaly was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn deriving_from_another_agents_private_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private evidence", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's derived belief", "agent-b", 0.5),
            std::slice::from_ref(&private),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("another agent's private belief cannot be evidence"),
    );
    for want in [
        private.0.as_str(),
        "visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(r#"match $b isa belief, has title "b's derived belief"; fetch { "k": "x" };"#)
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn deriving_from_another_agents_episode_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let episode = w
        .observe(
            &ctx_at("agent-a", at),
            EpisodeDraft {
                text: "a's observation".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's belief from a's episode", "agent-b", 0.5),
            std::slice::from_ref(&episode),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("another agent's episode cannot be evidence"),
    );
    for want in [
        episode.0.as_str(),
        "visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(
            r#"match $b isa belief, has title "b's belief from a's episode"; fetch { "k": "x" };"#,
        )
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn deriving_from_a_team_belief_and_an_own_episode_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let b = ctx_at("agent-b", at);
    let episode = w
        .observe(
            &b,
            EpisodeDraft {
                text: "b's observation".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team evidence", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    w.assert_belief(
        &b,
        belief("b's synthesis", "agent-b", 0.5),
        &[team, episode],
        DerivationMethod::LlmSynthesis,
    )
    .await
    .expect("a team belief and the caller's own episode are visible evidence");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A write whose ids match nothing fails and commits nothing.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn derive_with_a_missing_evidence_id_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let ep = w
        .observe(
            &ctx,
            EpisodeDraft {
                text: "real evidence".into(),
                event_time: ctx.occurred_at,
                ingest_time: ctx.occurred_at,
            },
        )
        .await
        .expect("observe");

    let msg = storage_msg(
        w.assert_belief(
            &ctx,
            belief("orphan derivation", "agent-1", 0.5),
            &[ep.clone(), MemId::new("mem/ep/does-not-exist")],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("a missing evidence id must fail the derive"),
    );
    for want in [
        ep.0.as_str(),
        "mem/ep/does-not-exist",
        "no memory item",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(
            r#"match $b isa belief, has title $t; $t == "orphan derivation"; fetch { "t": $t };"#,
        )
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn contest_with_a_missing_claim_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("a real claim", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");

    let msg = storage_msg(
        w.contest(&ctx, &[b.clone(), MemId::new("mem/bel/does-not-exist")])
            .await
            .expect_err("a missing claim must fail the contest"),
    );
    for want in [
        b.0.as_str(),
        "mem/bel/does-not-exist",
        "no belief",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let anomalies = fx
        .raw_fetch(r#"match $a isa anomaly, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert!(anomalies.is_empty(), "no anomaly was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_with_a_missing_assumption_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("resting belief", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");

    let msg = storage_msg(
        w.rests_on(&ctx, b.clone(), &[MemId::new("mem/bel/does-not-exist")])
            .await
            .expect_err("a missing assumption must fail rests_on"),
    );
    for want in [
        b.0.as_str(),
        "mem/bel/does-not-exist",
        "no memory item visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let edges = fx
        .raw_fetch(r#"match $r isa rests-on; $r links (resting: $x); $x has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert!(edges.is_empty(), "no rests-on was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn record_prediction_rejects_an_out_of_range_probability() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    for p in [1.5, -0.1, f64::NAN] {
        let err = w
            .record_prediction(&ctx, MemId::new("mem/bel/any"), p)
            .await
            .expect_err("an out-of-range probability must be refused");
        match err {
            EpistemicError::InvalidInput(m) => {
                assert!(
                    m.contains("probability") && m.contains(&p.to_string()),
                    "{m}"
                )
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert!(preds.is_empty(), "no prediction was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn record_prediction_on_a_missing_belief_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let msg = storage_msg(
        w.record_prediction(&ctx, MemId::new("mem/bel/does-not-exist"), 0.3)
            .await
            .expect_err("a missing belief must fail record_prediction"),
    );
    for want in [
        "mem/bel/does-not-exist",
        "does not exist",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert!(preds.is_empty(), "no prediction was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn recording_a_second_open_prediction_is_refused_and_commits_nothing() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("it will rain", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();

    let msg = storage_msg(
        w.record_prediction(&ctx, b.clone(), 0.7)
            .await
            .expect_err("a second open prediction must be refused"),
    );
    for want in [
        b.0.as_str(),
        "already has an open prediction",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert_eq!(preds.len(), 1, "exactly one prediction-resolution exists");
    w.resolve_prediction(&ctx, b, Outcome::Confirmed)
        .await
        .expect("the single open prediction still resolves");

    fx.drop_db().await;
}

#[tokio::test]
async fn recording_a_prediction_after_resolution_is_allowed() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("it will hail", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();
    w.resolve_prediction(&ctx, b.clone(), Outcome::Confirmed)
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.8)
        .await
        .expect("a resolved prediction no longer blocks a new one");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// An equal-or-higher entrenchment supersede SUCCEEDS.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_allows_equal_or_higher_entrenchment() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // EQUAL: a user-stated belief superseded by another user-stated belief.
    let v1 = w
        .assert_belief(
            &ctx,
            belief("v1", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let v2 = w
        .supersede(
            &ctx,
            v1.clone(),
            belief_ent("v2", "agent-1", 0.9, Entrenchment::UserStated),
            "revised by the same authority",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("equal-entrenchment supersede succeeds");
    assert!(w.is_superseded(&v1).await.unwrap(), "v1 is superseded");
    assert!(!w.is_superseded(&v2).await.unwrap(), "v2 is current");

    // HIGHER: an llm belief superseded by a more-entrenched inferred belief.
    let weak = w
        .assert_belief(
            &ctx,
            belief("weak llm claim", "agent-1", 0.4),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();
    let stronger = w
        .supersede(
            &ctx,
            weak.clone(),
            belief_ent(
                "stronger inferred claim",
                "agent-1",
                0.6,
                Entrenchment::Inferred,
            ),
            "upgraded",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("higher-entrenchment supersede succeeds");
    assert!(
        w.is_superseded(&weak).await.unwrap(),
        "the weak llm belief is superseded by a more-entrenched one"
    );
    assert!(!w.is_superseded(&stronger).await.unwrap());

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// contest builds a contradiction→anomaly hub; contradicts() reads it back.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn contest_and_contradicts() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let b1 = w
        .assert_belief(
            &ctx,
            belief("X is true", "agent-1", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b2 = w
        .assert_belief(
            &ctx,
            belief("X is false", "agent-1", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b3 = w
        .assert_belief(
            &ctx,
            belief("unrelated", "agent-1", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let anomaly = w.contest(&ctx, &[b1.clone(), b2.clone()]).await.unwrap();
    assert!(anomaly.0.starts_with("mem/anom/"));

    assert!(
        w.contradicts(&b1, &b2).await.unwrap(),
        "b1 and b2 share the contradiction hub"
    );
    assert!(!w.contradicts(&b1, &b3).await.unwrap(), "b1 and b3 do not");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// THE CRUX (invariant 8): a stub index surfaces a SUPERSEDED belief's id, but
// recall gates AFTER the authoritative fetch, so it is never returned.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_never_leaks_an_ann_surfaced_superseded_candidate() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("agent-1", dt("2026-01-02T00:00:00Z"));

    // Write two beliefs with the writer that has no index (writes only).
    let writer_only = fx.writer(None, None);
    let kept = writer_only
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("still valid belief", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let to_supersede = writer_only
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("obsolete belief", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    // Supersede it → it becomes gateable.
    let _new = writer_only
        .supersede(
            &ctx,
            to_supersede.clone(),
            belief("replacement", "agent-1", 0.9),
            "obsoleted",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    // The index deliberately surfaces the SUPERSEDED id first, then the kept id.
    let index = StubIndex::with(vec![
        (ConceptId(to_supersede.0.clone()), 0.99), // superseded — must be gated OUT
        (ConceptId(kept.0.clone()), 0.42),
    ]);
    let recaller = fx.writer(Some(Arc::new(StubEmbedder)), Some(index.clone()));

    let chunks = recaller
        .recall(
            &ctx,
            RecallQuery::now("anything"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .unwrap();

    let ids: Vec<String> = chunks.iter().map(|c| c.id.0.clone()).collect();
    assert!(ids.contains(&kept.0), "the still-valid belief is recalled");
    assert!(
        !ids.contains(&to_supersede.0),
        "the ANN-surfaced SUPERSEDED belief is gated out and never leaks (invariant 8)"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// As-of-T recall routes through believed-at and NEVER calls index.query.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_as_of_t_skips_the_index_entirely() {
    let fx = Fixture::new().await;
    let w0 = fx.writer(None, None);
    let b = w0
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("historical belief", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let index = StubIndex::with(vec![(ConceptId(b.0.clone()), 0.9)]);
    let w = fx.writer(Some(Arc::new(StubEmbedder)), Some(index.clone()));

    let q = RecallQuery {
        text: "historical".into(),
        as_of: Some(dt("2026-02-01T00:00:00Z")),
        known_at: None,
    };
    let chunks = w
        .recall(
            &ctx_at("agent-1", dt("2026-06-01T00:00:00Z")),
            q,
            ContextBudget { max_chunks: 5 },
        )
        .await
        .unwrap();

    assert!(
        !index.queried.load(Ordering::SeqCst),
        "an as-of-T recall must NOT touch the semantic index"
    );
    assert!(
        chunks.iter().any(|c| c.id == b),
        "believed-at returns the historical belief"
    );

    fx.drop_db().await;
}

/// Has `actor` write one episode at `at`, so its `agent` node exists.
async fn observe_as(w: &MemWriter, actor: &str, at: DateTime) {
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
async fn recall_as_of(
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

// ─────────────────────────────────────────────────────────────────────────────
// As-of recall applies the same visibility rule as present-state recall.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn as_of_recall_hides_another_agents_private_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = recall_as_of(
        &w,
        "agent-b",
        dt("2026-06-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        5,
    )
    .await;
    assert!(
        !got.contains(&private),
        "another agent's private belief must not surface in an as-of recall: {got:?}"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_returns_a_team_belief_to_another_agent() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's team belief", "agent-a", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = recall_as_of(
        &w,
        "agent-b",
        dt("2026-06-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        5,
    )
    .await;
    assert_eq!(got, vec![team], "a team belief is visible to another agent");

    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_returns_the_owners_private_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-b", dt("2026-01-01T00:00:00Z")),
            belief_vis("b's private belief", "agent-b", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = recall_as_of(
        &w,
        "agent-b",
        dt("2026-06-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        5,
    )
    .await;
    assert_eq!(got, vec![private], "the owner sees its own private belief");

    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_is_newest_first_and_truncates_deterministically() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let mut ids = Vec::new();
    for (i, at) in [
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
    ]
    .iter()
    .enumerate()
    {
        let id = w
            .assert_belief(
                &ctx_at("agent-a", dt(at)),
                belief_vis(
                    &format!("team belief {i}"),
                    "agent-a",
                    0.8,
                    Visibility::Team,
                ),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap();
        ids.push(id);
    }
    let want = vec![ids[2].clone(), ids[1].clone()];

    for call in 0..2 {
        let got = recall_as_of(
            &w,
            "agent-b",
            dt("2026-06-01T00:00:00Z"),
            dt("2026-02-01T00:00:00Z"),
            2,
        )
        .await;
        assert_eq!(
            got, want,
            "call {call}: the two newest valid-from, newest first"
        );
    }

    let tied_at = dt("2026-01-04T00:00:00Z");
    let mut tied = Vec::new();
    for i in 0..2 {
        tied.push(
            w.assert_belief(
                &ctx_at("agent-a", tied_at),
                belief_vis(
                    &format!("tied belief {i}"),
                    "agent-a",
                    0.8,
                    Visibility::Team,
                ),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap(),
        );
    }
    tied.sort_by(|x, y| x.0.cmp(&y.0));
    let got = recall_as_of(
        &w,
        "agent-b",
        dt("2026-06-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        3,
    )
    .await;
    assert_eq!(
        got,
        vec![tied[0].clone(), tied[1].clone(), ids[2].clone()],
        "beliefs sharing a valid-from are ordered by concept id"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// An actor that has never written has no agent node, so its as-of recall is empty.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn as_of_recall_for_an_actor_with_no_history_is_empty() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    w.assert_belief(
        &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
        belief_vis("a's shared belief", "agent-a", 0.8, Visibility::Shared),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();

    let got = recall_as_of(
        &w,
        "agent-never-wrote",
        dt("2026-06-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        5,
    )
    .await;
    assert!(got.is_empty(), "{got:?}");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// No index configured → recall falls back to select-for-context cleanly.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_falls_back_when_no_index() {
    let fx = Fixture::new().await;
    let now = dt("2026-01-02T00:00:00Z");
    let w = fx.writer(None, None); // no embedder, no index
    let b = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("recent salient belief", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let chunks = w
        .recall(
            &ctx_at("agent-1", now),
            RecallQuery::now("x"),
            ContextBudget { max_chunks: 5 },
        )
        .await
        .unwrap();
    assert!(
        chunks.iter().any(|c| c.id == b),
        "fallback recall surfaces the gated belief"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture tests: retrieval-score (decayed), select-for-context, canonical-entity,
// prediction lifecycle.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn retrieval_score_and_select_for_context() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let b = w
        .assert_belief(
            &ctx_at("agent-1", at),
            belief("scored belief", "agent-1", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // base-activation(1.0) + salience(0.5) = 1.5, near-zero age ⇒ decay ≈ 1.
    let score = w
        .retrieval_score(&b, at)
        .await
        .unwrap()
        .expect("belief has decay attrs");
    assert!(
        (score - 1.5).abs() < 1e-3,
        "retrieval-score ≈ 1.5, got {score}"
    );

    let selected = w
        .select_for_context(&ActorId::new("agent-1"), at)
        .await
        .unwrap();
    assert!(
        selected.iter().any(|(id, _)| id == &b),
        "select-for-context returns the gated belief"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn canonical_entity_reads_the_resolution_closure() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);

    // Seed a provable cross-source resolution.
    fx.raw_seed(
        r#"insert
             $ra isa concept, has concept-id "src-a/evil.com";
             $rb isa concept, has concept-id "src-b/evil.com";
             $res isa resolution, has concept-id "mem/bel/res", has belief-state "asserted";
             $ep isa episode, has concept-id "mem/ep/rs",
                 has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
             derivation (derived: $res, source: $ep), has derivation-method "type-join";
             resolves (resolution-belief: $res, record-a: $ra, record-b: $rb);"#,
    )
    .await;

    let mut canon = w
        .canonical_entity(&ConceptId::new("src-a/evil.com"))
        .await
        .unwrap();
    canon.sort();
    assert_eq!(
        canon,
        vec![
            ConceptId::new("src-a/evil.com"),
            ConceptId::new("src-b/evil.com")
        ],
        "provable resolution collapses both seams into one canonical class"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn prediction_lifecycle() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let b = w
        .assert_belief(
            &ctx,
            belief("it will rain", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();
    w.resolve_prediction(&ctx, b.clone(), Outcome::Confirmed)
        .await
        .unwrap();

    let rows = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $pr isa prediction-resolution, links (predicted-belief: $b, resolving-episode: $ep);
                 $pr has predicted-probability $p, has outcome $o;
               fetch {{ "p": $p, "o": $o }};"#,
            b.0
        ))
        .await;
    assert_eq!(
        rows.len(),
        1,
        "prediction resolved with an episode + outcome"
    );
    assert_eq!(rows[0]["o"], "confirmed");

    fx.drop_db().await;
}

/// The prediction-resolving episodes in the graph.
async fn resolving_episodes(fx: &Fixture) -> usize {
    fx.raw_fetch(
        r#"match $e isa episode, has title $t; $t like "^prediction resolved"; fetch { "t": $t };"#,
    )
    .await
    .len()
}

#[tokio::test]
async fn resolve_prediction_without_a_recorded_prediction_is_refused_and_commits_nothing() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("never predicted", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.resolve_prediction(&ctx, b.clone(), Outcome::Confirmed)
            .await
            .expect_err("no recorded prediction ⇒ nothing to resolve"),
    );
    for want in [
        b.0.as_str(),
        "matched 0 open prediction(s)",
        "exactly one is required",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(resolving_episodes(&fx).await, 0, "no resolving episode");

    fx.drop_db().await;
}

#[tokio::test]
async fn resolving_a_prediction_twice_is_refused() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("it will snow", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();
    w.resolve_prediction(&ctx, b.clone(), Outcome::Confirmed)
        .await
        .expect("the first resolution succeeds");

    let msg = storage_msg(
        w.resolve_prediction(&ctx, b.clone(), Outcome::Refuted)
            .await
            .expect_err("a resolved prediction cannot be resolved again"),
    );
    for want in [
        b.0.as_str(),
        "matched 0 open prediction(s)",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(
        resolving_episodes(&fx).await,
        1,
        "only the first resolution"
    );
    let outcomes = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $pr isa prediction-resolution, links (predicted-belief: $b), has outcome $o;
               fetch {{ "o": $o }};"#,
            b.0
        ))
        .await;
    assert_eq!(outcomes.len(), 1, "one outcome: {outcomes:?}");
    assert_eq!(outcomes[0]["o"], "confirmed");

    fx.drop_db().await;
}

/// A writer recording retrieval provenance whose recalls surface `evidence`.
fn recalling_writer(fx: &Fixture, evidence: &MemId) -> MemWriter {
    let index = StubIndex::with(vec![(ConceptId(evidence.0.clone()), 0.9)]);
    fx.writer(Some(Arc::new(StubEmbedder)), Some(index))
        .with_retrieval_provenance(true)
}

async fn recall_once(w: &MemWriter, ctx: &RunContext) {
    let chunks = w
        .recall(
            ctx,
            RecallQuery::now("anything"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .unwrap();
    assert!(!chunks.is_empty(), "the recall surfaced the evidence");
}

#[tokio::test]
async fn a_derive_that_used_two_retrievals_links_both() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("agent-1", dt("2026-01-02T00:00:00Z"));
    let evidence = fx
        .writer(None, None)
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("shared evidence", "agent-1", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let w = recalling_writer(&fx, &evidence);
    recall_once(&w, &ctx).await;
    recall_once(&w, &ctx).await;

    let synth = w
        .assert_belief(
            &ctx,
            belief("synthesized from two recalls", "agent-1", 0.7),
            std::slice::from_ref(&evidence),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("a derive over two retrievals commits");

    let links = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $re isa retrieval-event, has concept-id $rid;
                 informs-synthesis (retrieval: $re, synthesized: $b);
                 surfaced (surfacer: $re, item: $ev), has was-used $u;
                 $ev has concept-id "{}";
               fetch {{ "re": $rid, "u": $u }};"#,
            synth.0, evidence.0
        ))
        .await;
    assert_eq!(
        links.len(),
        2,
        "both retrievals inform the belief: {links:?}"
    );
    assert_ne!(links[0]["re"], links[1]["re"]);
    assert!(links.iter().all(|l| l["u"] == true), "{links:?}");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// One store fans reads out concurrently and serializes writers through the gate:
// many parallel recalls all succeed, and many parallel writes all commit atomically.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_reads_run_concurrently_and_writes_are_gated() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // Seed a few beliefs so recalls have current-state content to return.
    let seed = fx.writer(None, None);
    const N_SEED: usize = 5;
    for i in 0..N_SEED {
        seed.assert_belief(
            &ctx,
            belief(&format!("seed belief {i}"), "agent-1", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("seed commits");
    }

    // Many concurrent recalls through one shared store must all succeed and see the
    // committed state — the read path opens independent transactions with no lock.
    let reader = Arc::new(fx.writer(None, None));
    let reads: Vec<_> = (0..24)
        .map(|_| {
            let r = reader.clone();
            let c = ctx.clone();
            tokio::spawn(async move {
                r.recall(
                    &c,
                    RecallQuery::now("seed"),
                    ContextBudget { max_chunks: 10 },
                )
                .await
            })
        })
        .collect();
    for h in reads {
        let chunks = h.await.expect("read task joins").expect("recall ok");
        assert_eq!(
            chunks.len(),
            N_SEED,
            "each concurrent recall sees every seed"
        );
    }

    // Many concurrent writers through one shared store must all commit. The
    // single-permit gate serializes them, so none conflict and each persists.
    let writer = Arc::new(fx.writer(None, None));
    const N_WRITES: usize = 12;
    let writes: Vec<_> = (0..N_WRITES)
        .map(|i| {
            let w = writer.clone();
            let c = ctx.clone();
            tokio::spawn(async move {
                w.assert_belief(
                    &c,
                    belief(&format!("concurrent write {i}"), "agent-2", 0.6),
                    &[],
                    DerivationMethod::HumanAssertion,
                )
                .await
            })
        })
        .collect();
    let mut ids = std::collections::HashSet::new();
    for h in writes {
        let id = h.await.expect("write task joins").expect("assert commits");
        ids.insert(id.0);
    }
    assert_eq!(
        ids.len(),
        N_WRITES,
        "every concurrent write committed a distinct belief"
    );

    // All seed + concurrent writes are durably present (no lost updates from overlap).
    let all = fx
        .raw_fetch(r#"match $b isa belief, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert_eq!(
        all.len(),
        N_SEED + N_WRITES,
        "all concurrently-written beliefs persisted alongside the seeds"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// retract: withdraws a current, visible belief with no replacement, records who
// withdrew it, in which run and why, and reports the visible current beliefs that
// rested on it.
// ─────────────────────────────────────────────────────────────────────────────

/// The `retraction` edges on belief `id`: retractor agent-id, run-id and created-at.
async fn retractions_of(fx: &Fixture, id: &MemId) -> Vec<serde_json::Value> {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $r isa retraction, links (retracted: $b, retractor: $ag, run: $run);
             $ag has agent-id $aid; $run has run-id $rid; $r has created-at $ca;
           fetch {{ "aid": $aid, "rid": $rid, "ca": $ca }};"#,
        id.0
    ))
    .await
}

/// The `retraction-reason` values recorded for belief `id`.
async fn retraction_reasons(fx: &Fixture, id: &MemId) -> Vec<String> {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $r isa retraction, links (retracted: $b), has retraction-reason $why;
           fetch {{ "why": $why }};"#,
        id.0
    ))
    .await
    .iter()
    .map(|r| r["why"].as_str().unwrap().to_string())
    .collect()
}

/// A present-state recall by `actor` at `at`.
async fn recall_now(w: &MemWriter, actor: &str, at: DateTime) -> Vec<MemId> {
    w.recall(
        &ctx_at(actor, at),
        RecallQuery {
            text: String::new(),
            as_of: None,
            known_at: None,
        },
        ContextBudget { max_chunks: 20 },
    )
    .await
    .expect("recall")
    .into_iter()
    .map(|c| c.id)
    .collect()
}

#[tokio::test]
async fn retract_flips_state_closes_the_window_and_records_who_and_why() {
    let fx = Fixture::new().await;
    let b = assert_at(
        &fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "the host is compromised",
    )
    .await;
    let ctx = ctx_at("agent-1", dt("2026-03-01T00:00:00Z"));
    // The retraction's created-at is its write stamp.
    let radius = fx
        .writer_stamping_at(dt("2026-03-01T00:00:00Z"))
        .await
        .retract(&ctx, b.clone(), Some("wrong host"))
        .await
        .unwrap();
    assert!(radius.is_empty(), "{radius:?}");

    assert_eq!(belief_state(&fx, &b).await, "retracted");
    assert_eq!(closed_at(&fx, &b).await, vec![dt("2026-03-01T00:00:00Z")]);
    let edges = retractions_of(&fx, &b).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0]["aid"], "agent-1");
    assert_eq!(edges[0]["rid"], ctx.run_id.to_string());
    assert!(
        edges[0]["ca"]
            .as_str()
            .unwrap()
            .starts_with("2026-03-01T00:00:00"),
        "{edges:?}"
    );
    assert_eq!(retraction_reasons(&fx, &b).await, vec!["wrong host"]);
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_without_a_reason_writes_no_reason() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "unsure").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(retractions_of(&fx, &b).await.len(), 1);
    assert!(retraction_reasons(&fx, &b).await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retracted_belief_leaves_present_state_recall_and_gate() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "withdrawn soon").await;
    let keep = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "still held").await;
    let now = dt("2026-01-03T00:00:00Z");
    assert!(w.gate(&b, &ActorId::new("agent-1"), now).await.unwrap());
    w.retract(
        &ctx_at("agent-1", dt("2026-01-02T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    assert!(!w.gate(&b, &ActorId::new("agent-1"), now).await.unwrap());
    assert!(
        w.is_superseded(&b).await.unwrap(),
        "retracted counts as not current"
    );
    assert_eq!(recall_now(&w, "agent-1", now).await, vec![keep]);
    fx.drop_db().await;
}

/// A retraction says the belief was never true: current knowledge never returns it,
/// and the record of what was believed before the retraction keeps it.
#[tokio::test]
async fn a_retracted_belief_leaves_believed_at_and_stays_in_believed_as_of() {
    let fx = Fixture::new().await;
    let (jan1, feb1, mar1) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
    );
    let b = assert_at(
        &fx.writer_stamping_at(jan1).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "held a while",
    )
    .await;
    fx.writer_stamping_at(mar1)
        .await
        .retract(&ctx_at("agent-1", mar1), b.clone(), None)
        .await
        .unwrap();
    let w = fx.writer(None, None);
    let run = dt("2026-06-01T00:00:00Z");
    let ctx = ctx_at("agent-1", run);
    for at in [
        "2026-01-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        "2026-03-01T00:00:00Z",
        "2026-04-01T00:00:00Z",
    ] {
        assert!(
            w.believed_at(&ctx, dt(at)).await.unwrap().is_empty(),
            "as of {at}"
        );
        assert!(
            recall_as_of(&w, "agent-1", run, dt(at), 5).await.is_empty(),
            "as-of recall at {at}"
        );
    }
    assert_eq!(
        w.believed_as_of(&ctx, feb1, feb1).await.unwrap(),
        vec![b.clone()],
        "as recorded on Feb 1, it held on Feb 1"
    );
    assert_eq!(
        w.believed_as_of(&ctx, feb1, dt("2026-02-28T23:59:59Z"))
            .await
            .unwrap(),
        vec![b.clone()],
        "as recorded just before the retraction"
    );
    assert!(
        w.believed_as_of(&ctx, feb1, mar1).await.unwrap().is_empty(),
        "as recorded at the retraction"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_same_instant_retract_is_returned_by_no_as_of_read() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = "2026-01-01T00:00:00Z";
    let b = assert_at(&w, "agent-1", t, "asserted and withdrawn in one run").await;
    w.retract(&ctx_at("agent-1", dt(t)), b.clone(), None)
        .await
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    assert!(w.believed_at(&ctx, dt(t)).await.unwrap().is_empty());
    assert!(
        recall_as_of(&w, "agent-1", dt("2026-06-01T00:00:00Z"), dt(t), 5)
            .await
            .is_empty(),
        "as-of recall at the retraction instant does not return it"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_another_agents_private_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let hidden = storage_msg(
        w.retract(&ctx_at("agent-b", at), private.clone(), Some("r"))
            .await
            .expect_err("another agent's private belief cannot be retracted"),
    );
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(hidden.contains(want), "{want}: {hidden}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    assert!(retractions_of(&fx, &private).await.is_empty());
    assert!(closed_at(&fx, &private).await.is_empty());

    let missing = MemId::new("mem/bel/NOPE");
    let absent = storage_msg(
        w.retract(&ctx_at("agent-b", at), missing.clone(), Some("r"))
            .await
            .expect_err("a missing belief cannot be retracted"),
    );
    assert_eq!(
        hidden.replace(&private.0, "<id>"),
        absent.replace(&missing.0, "<id>"),
        "a refusal does not reveal whether the belief exists"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_team_belief_of_another_agent_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.retract(
        &ctx_at("agent-b", dt("2026-01-02T00:00:00Z")),
        team.clone(),
        None,
    )
    .await
    .expect("a team belief is visible to agent-b");
    assert_eq!(belief_state(&fx, &team).await, "retracted");
    let edges = retractions_of(&fx, &team).await;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["aid"], "agent-b", "the retractor is the caller");
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_superseded_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first view").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        old.clone(),
        belief("second view", "agent-1", 0.8),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let msg = storage_msg(
        w.retract(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            None,
        )
        .await
        .expect_err("a superseded belief cannot be retracted"),
    );
    assert!(
        msg.contains("not a current belief visible to the caller"),
        "{msg}"
    );
    assert_eq!(belief_state(&fx, &old).await, "superseded");
    assert!(retractions_of(&fx, &old).await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_twice_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "once only").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    let rows = validity_rows(&fx, &b).await;
    w.retract(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .expect_err("an already retracted belief cannot be retracted again");
    assert_eq!(retractions_of(&fx, &b).await.len(), 1);
    assert_eq!(validity_rows(&fx, &b).await, rows, "the first close stands");
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_missing_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let msg = storage_msg(
        w.retract(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            MemId::new("mem/bel/NOPE"),
            None,
        )
        .await
        .expect_err("a missing belief cannot be retracted"),
    );
    assert!(msg.contains("mem/bel/NOPE"), "{msg}");
    assert!(msg.contains("nothing was committed"), "{msg}");
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_reports_the_visible_current_beliefs_that_rested_on_it() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let me = ctx_at("agent-1", at);
    let derive = |text: &'static str, from: MemId, ctx: RunContext, owner: &'static str| {
        let w = &w;
        async move {
            w.assert_belief(
                &ctx,
                belief(text, owner, 0.6),
                &[from],
                DerivationMethod::TypeJoin,
            )
            .await
            .unwrap()
        }
    };
    let root = w
        .assert_belief(
            &me,
            belief_vis("root", "agent-1", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let d1 = derive("d1", root.clone(), me.clone(), "agent-1").await;
    let d2 = derive("d2", d1.clone(), me.clone(), "agent-1").await;
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "assumes root").await;
    w.rests_on(&me, a.clone(), std::slice::from_ref(&root))
        .await
        .unwrap();
    let p = derive("p", root.clone(), ctx_at("agent-2", at), "agent-2").await;
    let s = derive("s", root.clone(), me.clone(), "agent-1").await;
    w.supersede(
        &me,
        s.clone(),
        belief("s2", "agent-1", 0.6),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let x = derive("x", root.clone(), me.clone(), "agent-1").await;
    w.retract(&me, x.clone(), None).await.unwrap();
    w.rests_on(&me, root.clone(), std::slice::from_ref(&d1))
        .await
        .unwrap();

    let radius = w
        .retract(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            root.clone(),
            None,
        )
        .await
        .unwrap();
    let mut want = vec![a, d1, d2];
    want.sort_by(|l, r| l.0.cmp(&r.0));
    assert_eq!(radius, want);
    for gone in [&root, &p, &s, &x] {
        assert!(!radius.contains(gone), "{gone:?} in {radius:?}");
    }
    fx.drop_db().await;
}

// ── rests_on: stamped, visibility-gated ──────────────────────────────────────

/// The `rests-on` edges resting on `id`: declarer agent-id, run-id and created-at.
async fn rests_on_edges(fx: &Fixture, id: &MemId) -> Vec<serde_json::Value> {
    fx.raw_fetch(&format!(
        r#"match $r has concept-id "{}";
             $e isa rests-on, links (resting: $r, declarer: $ag, run: $run);
             $ag has agent-id $aid; $run has run-id $rid; $e has created-at $ca;
           fetch {{ "aid": $aid, "rid": $rid, "ca": $ca }};"#,
        id.0
    ))
    .await
}

/// Every `rests-on` edge in the database, by its resting item's concept-id.
async fn all_rests_on(fx: &Fixture) -> Vec<serde_json::Value> {
    fx.raw_fetch(
        r#"match $e isa rests-on, links (resting: $x); $x has concept-id $c; fetch { "c": $c };"#,
    )
    .await
}

#[tokio::test]
async fn rests_on_stamps_the_declarer_the_run_and_the_time() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "the assumption").await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "the dependent").await;

    // A second run, at a later time, declares the dependency: its run node is new.
    let ctx2 = ctx_at("agent-1", dt("2026-02-01T00:00:00Z"));
    // The edge's created-at is its write stamp.
    fx.writer_stamping_at(dt("2026-02-01T00:00:00Z"))
        .await
        .rests_on(&ctx2, b.clone(), std::slice::from_ref(&a))
        .await
        .expect("rests_on");

    let edges = rests_on_edges(&fx, &b).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0]["aid"], "agent-1");
    assert_eq!(edges[0]["rid"], ctx2.run_id.to_string());
    assert!(
        edges[0]["ca"]
            .as_str()
            .unwrap()
            .starts_with("2026-02-01T00:00:00"),
        "{edges:?}"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_another_agents_private_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let mine = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's belief").await;
    let missing = MemId::new("mem/bel/NOPE");
    let b_ctx = ctx_at("agent-b", at);

    // As the assumption.
    let hidden = storage_msg(
        w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&private))
            .await
            .expect_err("another agent's private belief is not an assumption b can name"),
    );
    let absent = storage_msg(
        w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&missing))
            .await
            .expect_err("a missing assumption"),
    );
    assert!(hidden.contains("nothing was committed"), "{hidden}");
    assert_eq!(
        hidden.replace(&private.0, "<id>"),
        absent.replace(&missing.0, "<id>"),
        "a refused assumption does not reveal whether it exists"
    );

    // As the resting item.
    let hidden = storage_msg(
        w.rests_on(&b_ctx, private.clone(), std::slice::from_ref(&mine))
            .await
            .expect_err("b cannot hang a dependency on a's private belief"),
    );
    let absent = storage_msg(
        w.rests_on(&b_ctx, missing.clone(), std::slice::from_ref(&mine))
            .await
            .expect_err("a missing resting item"),
    );
    assert_eq!(
        hidden.replace(&private.0, "<id>"),
        absent.replace(&missing.0, "<id>"),
        "a refused resting item does not reveal whether it exists"
    );

    assert!(
        all_rests_on(&fx).await.is_empty(),
        "no rests-on was committed"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_a_team_belief_of_another_agent_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let theirs = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's other team belief", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // A never-seen agent in a fresh run: this write creates its agent and run nodes.
    let newcomer = ctx_at("agent-new", dt("2026-01-02T00:00:00Z"));
    w.rests_on(&newcomer, theirs.clone(), std::slice::from_ref(&team))
        .await
        .expect("team beliefs are visible to agent-new");
    let edges = rests_on_edges(&fx, &theirs).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0]["aid"], "agent-new", "the declarer is the caller");
    assert_eq!(edges[0]["rid"], newcomer.run_id.to_string());
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_refuses_a_repeated_assumption() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "a").await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "b").await;
    let err = w
        .rests_on(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            b,
            &[a.clone(), a.clone()],
        )
        .await
        .expect_err("a repeated assumption");
    assert!(
        err.to_string()
            .contains(&format!("rests_on names assumption {} more than once", a.0)),
        "{err}"
    );
    assert!(all_rests_on(&fx).await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_refuses_a_self_dependency() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "a").await;
    let err = w
        .rests_on(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            a.clone(),
            std::slice::from_ref(&a),
        )
        .await
        .expect_err("a belief resting on itself");
    assert!(
        err.to_string()
            .contains(&format!("rests_on: {} cannot rest on itself", a.0)),
        "{err}"
    );
    assert!(all_rests_on(&fx).await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_gates_the_resting_item_and_every_assumption_in_one_call() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let mine = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's belief").await;
    let other = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's other").await;
    w.rests_on(
        &ctx_at("agent-b", at),
        mine.clone(),
        &[other.clone(), private],
    )
    .await
    .expect_err("one invisible assumption refuses the whole edge");
    w.rests_on(&ctx_at("agent-b", at), mine.clone(), &[other])
        .await
        .expect("visible ids in both positions pass");
    assert_eq!(all_rests_on(&fx).await.len(), 1);
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_accepts_the_callers_own_episode_and_refuses_another_agents() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let episode = |actor: &str| EpisodeDraft {
        text: format!("{actor} saw something"),
        event_time: at,
        ingest_time: at,
    };
    let my_ep = w
        .observe(&ctx_at("agent-b", at), episode("agent-b"))
        .await
        .unwrap();
    let their_ep = w
        .observe(&ctx_at("agent-a", at), episode("agent-a"))
        .await
        .unwrap();
    let mine = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's belief").await;
    let b_ctx = ctx_at("agent-b", at);

    w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&my_ep))
        .await
        .expect("b's own episode is an assumption b can name");
    w.rests_on(&b_ctx, my_ep.clone(), std::slice::from_ref(&mine))
        .await
        .expect("b's own episode can rest on b's belief");
    w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&their_ep))
        .await
        .expect_err("a's episode is not visible to b, as an assumption");
    w.rests_on(&b_ctx, their_ep, std::slice::from_ref(&mine))
        .await
        .expect_err("a's episode is not visible to b, as the resting item");
    assert_eq!(all_rests_on(&fx).await.len(), 2);
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_accepts_a_superseded_assumption() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first view").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        old.clone(),
        belief("second view", "agent-1", 0.8),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let dependent = assert_at(&w, "agent-1", "2026-02-02T00:00:00Z", "built on the first").await;
    w.rests_on(
        &ctx_at("agent-1", dt("2026-02-02T00:00:00Z")),
        dependent.clone(),
        std::slice::from_ref(&old),
    )
    .await
    .expect("visibility, not belief state, gates rests_on");
    assert_eq!(rests_on_edges(&fx, &dependent).await.len(), 1);
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_twice_lists_the_dependent_once_in_the_blast_radius() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let root = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "root").await;
    let dep = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "dependent").await;
    for day in ["2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"] {
        w.rests_on(
            &ctx_at("agent-1", dt(day)),
            dep.clone(),
            std::slice::from_ref(&root),
        )
        .await
        .expect("rests_on");
    }
    assert_eq!(
        rests_on_edges(&fx, &dep).await.len(),
        2,
        "each call is one edge"
    );
    let radius = w
        .retract(&ctx_at("agent-1", dt("2026-01-04T00:00:00Z")), root, None)
        .await
        .expect("retract");
    assert_eq!(radius, vec![dep]);
    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_another_agents_episode_is_refused_like_a_missing_one() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let theirs = w
        .observe(
            &ctx_at("agent-a", at),
            EpisodeDraft {
                text: "agent-a saw something".to_string(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();
    let mine = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's belief").await;
    let missing = MemId::new("mem/ep/NOPE");
    let b_ctx = ctx_at("agent-b", at);
    for (hidden_call, absent_call) in [
        (
            w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&theirs))
                .await,
            w.rests_on(&b_ctx, mine.clone(), std::slice::from_ref(&missing))
                .await,
        ),
        (
            w.rests_on(&b_ctx, theirs.clone(), std::slice::from_ref(&mine))
                .await,
            w.rests_on(&b_ctx, missing.clone(), std::slice::from_ref(&mine))
                .await,
        ),
    ] {
        let hidden = storage_msg(hidden_call.expect_err("a's episode is not visible to b"));
        let absent = storage_msg(absent_call.expect_err("a missing episode"));
        assert_eq!(
            hidden.replace(&theirs.0, "<id>"),
            absent.replace(&missing.0, "<id>"),
            "a refused episode does not reveal whether it exists"
        );
    }
    assert!(all_rests_on(&fx).await.is_empty());
    fx.drop_db().await;
}

/// One `bundle` row whose `synced-at` is the write stamp.
fn stamped_bundle(name: &str) -> gecko_extension_api::GraphWrite {
    gecko_extension_api::GraphWrite::single(
        "given $n: string, $t: datetime; insert $b isa bundle, has bundle-name == $n, has synced-at == $t;",
        vec!["n".to_string(), "t".to_string()],
        vec![
            gecko_extension_api::GraphValue::from(name),
            gecko_extension_api::GraphValue::WriteStamp,
        ],
    )
}

#[tokio::test]
async fn stamps_strictly_increase_per_database_in_commit_order() {
    use gecko_engine::db::write_stamp::StepClock;
    use gecko_extension_api::GraphStore;

    let fx = Fixture::new().await;
    // A clock that runs backwards after its first reading.
    let t = dt("2026-03-08T07:30:00Z");
    let clock = Arc::new(StepClock::new(vec![
        t + chrono::Duration::seconds(10),
        t,
        t + chrono::Duration::seconds(5),
    ]));
    let handle = fx
        .shared
        .lock()
        .await
        .graph_handle()
        .await
        .expect("graph handle")
        .with_clock(clock);
    let (a, b) = (
        RouterGraphStore::from_handle(handle.clone()),
        RouterGraphStore::from_handle(handle),
    );

    let mut returned = Vec::new();
    for (store, name) in [(&a, "b0"), (&b, "b1"), (&a, "b2"), (&b, "b3")] {
        let stamp = store
            .write(&[stamped_bundle(name)])
            .await
            .expect("stamped write")
            .expect("a stamp was used");
        returned.push(stamp);
    }
    assert!(
        returned.windows(2).all(|w| w[0] < w[1]),
        "stamps follow commit order: {returned:?}"
    );

    let rows = fx
        .raw_fetch(
            "match $b isa bundle, has bundle-name $n, has synced-at $t; \
             fetch { \"n\": $n, \"t\": $t };",
        )
        .await;
    let mut stored: Vec<(String, String)> = rows
        .iter()
        .map(|r| {
            (
                r["n"].as_str().unwrap().to_string(),
                r["t"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    stored.sort();
    assert_eq!(stored.len(), 4);
    for (i, (name, text)) in stored.iter().enumerate() {
        assert_eq!(name, &format!("b{i}"));
        let parsed = chrono::NaiveDateTime::parse_from_str(
            text.trim_end_matches('Z'),
            "%Y-%m-%dT%H:%M:%S%.f",
        )
        .expect("a stored datetime")
        .and_utc();
        assert_eq!(parsed, returned[i], "the stored stamp is the returned one");
    }
    fx.drop_db().await;
}

// ── Bitemporal intervals: `belief-validity` rows ─────────────────────────────

/// A `belief-validity` row: (valid-from, valid-to, recorded-from, recorded-to).
type ValidityRow = (DateTime, Option<DateTime>, DateTime, Option<DateTime>);

/// A fetched graph datetime as a UTC instant.
fn graph_dt(v: &serde_json::Value) -> DateTime {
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
async fn validity_rows(fx: &Fixture, id: &MemId) -> Vec<ValidityRow> {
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
async fn all_validity_rows(fx: &Fixture) -> Vec<(String, ValidityRow)> {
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
fn tql_dt(t: DateTime) -> String {
    t.naive_utc().format("%Y-%m-%dT%H:%M:%S%.f").to_string()
}

/// The concept-ids of the beliefs a query binding `$b` returns, sorted.
async fn belief_ids(fx: &Fixture, query: &str) -> Vec<String> {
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

/// The concept-ids `believed-as-of(vt, tt)` returns, sorted.
async fn believed_as_of_ids(fx: &Fixture, vt: DateTime, tt: DateTime) -> Vec<String> {
    belief_ids(
        fx,
        &format!(
            "match let $b in believed-as-of({}, {});",
            tql_dt(vt),
            tql_dt(tt)
        ),
    )
    .await
}

/// The concept-ids of the beliefs for which `held-as-of(b, vt, tt)` is true, sorted.
async fn held_as_of_ids(fx: &Fixture, vt: DateTime, tt: DateTime) -> Vec<String> {
    belief_ids(
        fx,
        &format!(
            "match $b isa belief; true == held-as-of($b, {}, {});",
            tql_dt(vt),
            tql_dt(tt)
        ),
    )
    .await
}

/// Whether `holds-at(id, vt)` is true.
async fn holds_at(fx: &Fixture, id: &MemId, vt: DateTime) -> bool {
    belief_ids(
        fx,
        &format!(
            r#"match $b isa belief, has concept-id "{}"; true == holds-at($b, {});"#,
            id.0,
            tql_dt(vt)
        ),
    )
    .await
    .contains(&id.0)
}

impl Fixture {
    /// A writer whose writes are stamped by a fresh stamper over a clock fixed at
    /// `at`, so its first write is stamped exactly `at`.
    async fn writer_stamping_at(&self, at: DateTime) -> MemWriter {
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

#[tokio::test]
async fn assert_writes_one_open_interval_from_occurred_at_recorded_at_the_stamp() {
    let fx = Fixture::new().await;
    let stamp = dt("2026-03-08T07:30:00Z");
    let w = fx.writer_stamping_at(stamp).await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "host x is internal").await;
    assert_eq!(
        validity_rows(&fx, &b).await,
        vec![(dt("2026-01-01T00:00:00Z"), None, stamp, None)],
        "one open interval from occurred_at, recorded from the stamp"
    );
    fx.drop_db().await;
}

/// The late world change of design §1.2: B1 is asserted on Jan 1 with evidence, and
/// on Mar 15 the world is learned to have changed on Feb 15. Returns B1, B2 and
/// B1's evidence.
async fn late_world_change(fx: &Fixture) -> (MemId, MemId, MemId) {
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_stamping_at(jan1).await;
    let ep = observe_at(&w, "agent-1", jan1, "scan shows host x internal").await;
    let b1 = w
        .assert_belief(
            &ctx_at("agent-1", jan1),
            belief("host x is internal", "agent-1", 0.8),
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
            belief("host x is internet-facing", "agent-1", 0.8),
            "exposed since feb 15",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    (b1, b2, ep)
}

#[tokio::test]
async fn a_late_world_change_keeps_the_as_of_record() {
    let fx = Fixture::new().await;
    let (b1, b2, ep) = late_world_change(&fx).await;
    let (jan1, feb15, mar15) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-02-15T00:00:00Z"),
        dt("2026-03-15T00:00:00Z"),
    );

    assert_eq!(
        validity_rows(&fx, &b1).await,
        vec![
            (jan1, None, jan1, Some(mar15)),
            (jan1, Some(feb15), mar15, None),
        ],
        "B1: r1 closed on system time at the stamp, r2 ending at the effective time"
    );
    assert_eq!(
        validity_rows(&fx, &b2).await,
        vec![(feb15, None, mar15, None)],
        "B2: r3 from the effective time, recorded from the stamp"
    );

    let (feb10, feb25) = (dt("2026-02-10T00:00:00Z"), dt("2026-02-25T00:00:00Z"));
    assert_eq!(
        believed_as_of_ids(&fx, feb25, feb25).await,
        vec![b1.0.clone()],
        "as recorded on Feb 25, B1 held on Feb 25"
    );
    assert_eq!(
        believed_as_of_ids(&fx, feb25, dt("2026-03-16T00:00:00Z")).await,
        vec![b2.0.clone()],
        "as recorded after Mar 15, B2 held on Feb 25"
    );
    assert!(holds_at(&fx, &b1, feb10).await, "B1 holds on Feb 10 (r2)");
    assert!(
        !holds_at(&fx, &b1, feb25).await,
        "B1 no longer holds on Feb 25"
    );
    assert!(holds_at(&fx, &b2, feb25).await, "B2 holds on Feb 25 (r3)");
    assert!(
        !holds_at(&fx, &b2, feb10).await,
        "B2 does not hold on Feb 10"
    );

    let sources = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 derivation (derived: $b, source: $s); $s has concept-id $sid;
               fetch {{ "s": $sid }};"#,
            b1.0
        ))
        .await;
    assert_eq!(
        sources.len(),
        1,
        "B1's derivation still links B1: {sources:?}"
    );
    assert_eq!(sources[0]["s"], ep.0.as_str());
    let owners = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 ownership (owned: $b, owner: $ag); $ag has agent-id $aid;
               fetch {{ "aid": $aid }};"#,
            b1.0
        ))
        .await;
    assert_eq!(owners.len(), 1, "B1's ownership still links B1: {owners:?}");
    assert_eq!(owners[0]["aid"], "agent-1");
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_as_of_agrees_with_held_as_of() {
    let fx = Fixture::new().await;
    late_world_change(&fx).await;
    let worlds = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-02-14T23:59:59Z",
        "2026-02-15T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-15T00:00:00Z",
    ];
    let systems = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-14T23:59:59Z",
        "2026-03-15T00:00:00Z",
        "2026-03-16T00:00:00Z",
    ];
    let mut nonempty = 0;
    for vt in worlds {
        for tt in systems {
            let (vt, tt) = (dt(vt), dt(tt));
            let scan = believed_as_of_ids(&fx, vt, tt).await;
            assert_eq!(
                scan,
                held_as_of_ids(&fx, vt, tt).await,
                "believed-as-of({vt}, {tt}) is the beliefs held-as-of then"
            );
            nonempty += usize::from(!scan.is_empty());
        }
    }
    assert!(nonempty > 0, "some points hold a belief");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_world_change_never_rewrites_a_committed_valid_to() {
    let fx = Fixture::new().await;
    let (_, b2, _) = late_world_change(&fx).await;
    let windows = |rows: &[(String, ValidityRow)]| {
        rows.iter()
            .map(|(id, (vf, vt, rf, _))| (id.clone(), *vf, *vt, *rf))
            .collect::<Vec<_>>()
    };
    let before = all_validity_rows(&fx).await;
    assert!(
        before.iter().any(|(_, (_, vt, _, _))| vt.is_some()),
        "a committed valid-to exists before the second change: {before:?}"
    );
    fx.writer_stamping_at(dt("2026-05-01T00:00:00Z"))
        .await
        .supersede(
            &ctx_at("agent-1", dt("2026-04-01T00:00:00Z")),
            b2,
            belief("host x is decommissioned", "agent-1", 0.8),
            "retired apr 1",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let after = all_validity_rows(&fx).await;
    let after_windows = windows(&after);
    for row in windows(&before) {
        assert!(
            after_windows.contains(&row),
            "the committed row {row:?} keeps its window; after: {after:?}"
        );
    }
    assert!(after.len() > before.len(), "the change appended rows");
    fx.drop_db().await;
}

/// The belief-tier fingerprint of the fixture's database.
async fn fingerprint(fx: &Fixture) -> BeliefTierFingerprint {
    let mut router = fx.shared.lock().await;
    let tx = router.begin_read().await.expect("read tx");
    let surface = belief_tier_surface(&tx, mem_gecko::BELIEF_TIER_ROOT)
        .await
        .expect("belief-tier surface");
    belief_tier_fingerprint(&tx, &surface)
        .await
        .expect("belief-tier fingerprint")
}

/// A world change whose effective time is the old belief's start is a correction: the
/// old interval is closed on system time and no truncated row is written.
#[tokio::test]
async fn a_same_instant_world_change_is_applied_as_a_correction() {
    let fx = Fixture::new().await;
    let t = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:05Z")).await;
    let b1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first take").await;
    let before = fingerprint(&fx).await;
    let b2 = w
        .supersede(
            &ctx_at("agent-1", t),
            b1.clone(),
            belief("second take", "agent-1", 0.8),
            "same run",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let after = fingerprint(&fx).await;

    let rows = validity_rows(&fx, &b1).await;
    assert_eq!(rows.len(), 1, "no truncated row: {rows:?}");
    let (vf, vt, rf, rt) = rows[0];
    assert_eq!((vf, vt), (t, None), "the committed window is untouched");
    let closed = rt.expect("the old interval is closed on system time");
    assert!(closed > rf, "{rows:?}");
    assert_eq!(
        validity_rows(&fx, &b2).await,
        vec![(t, None, closed, None)],
        "the successor's interval is recorded from the closing stamp"
    );

    let changes: BTreeMap<(String, BeliefTierMeasure), i64> = before
        .changes_to(&after)
        .into_iter()
        .map(|c| ((c.label.clone(), c.measure), c.delta()))
        .collect();
    let of = |label: &str, measure| changes.get(&(label.to_string(), measure)).copied();
    assert_eq!(
        (
            of("belief-validity", BeliefTierMeasure::Instances),
            of("belief-validity", BeliefTierMeasure::Attributes),
            of("belief-validity", BeliefTierMeasure::Links),
        ),
        (Some(1), Some(3), Some(1)),
        "one row for the successor and one recorded-to on the old row: {changes:?}"
    );
    assert_eq!(
        of("belief", BeliefTierMeasure::Instances),
        Some(1),
        "{changes:?}"
    );
    assert_eq!(
        of("supersession", BeliefTierMeasure::Instances),
        Some(1),
        "{changes:?}"
    );
    let b2_attributes = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has $a; fetch {{ "k": "x" }};"#,
            b2.0
        ))
        .await
        .len() as i64;
    assert_eq!(
        of("belief", BeliefTierMeasure::Attributes),
        Some(b2_attributes),
        "the old belief gains or loses no attribute: {changes:?}"
    );
    assert_eq!(of("retraction", BeliefTierMeasure::Instances), None);

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    for at in [t, dt("2026-02-01T00:00:00Z")] {
        assert_eq!(w.believed_at(&ctx, at).await.unwrap(), vec![b2.clone()]);
    }
    assert_eq!(
        w.believed_as_of(&ctx, t, rf).await.unwrap(),
        vec![b1.clone()],
        "as recorded before the correction, the old belief held"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retract_closes_every_open_interval() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "flaky claim").await;
    // A second current interval, later in world time.
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           insert belief-validity (subject: $b), has valid-from 2026-06-01T00:00:00,
                  has recorded-from 2026-01-02T00:00:00;"#,
        b.0
    ))
    .await;
    let stamp = dt("2026-03-01T00:00:00Z");
    fx.writer_stamping_at(stamp)
        .await
        .retract(&ctx_at("agent-1", stamp), b.clone(), Some("never true"))
        .await
        .unwrap();
    let rows = validity_rows(&fx, &b).await;
    assert_eq!(rows.len(), 2, "no row is added: {rows:?}");
    for (_, _, _, rt) in &rows {
        assert_eq!(*rt, Some(stamp), "every open interval is closed: {rows:?}");
    }
    fx.drop_db().await;
}

/// The `recorded-to` values on belief `id`'s closed rows.
async fn closed_at(fx: &Fixture, id: &MemId) -> Vec<DateTime> {
    validity_rows(fx, id)
        .await
        .iter()
        .filter_map(|r| r.3)
        .collect()
}

#[tokio::test]
async fn edges_and_intervals_share_the_write_stamp() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let b1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "b1").await;
    let c1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "c1").await;
    let c2 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "c2").await;

    let mar15 = dt("2026-03-15T00:00:00Z");
    let b2 = fx
        .writer_stamping_at(mar15)
        .await
        .supersede(
            &ctx_at("agent-1", dt("2026-02-15T00:00:00Z")),
            b1.clone(),
            belief("b2", "agent-1", 0.8),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let superseded = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $s isa supersession, links (superseded: $b), has created-at $ca;
               fetch {{ "ca": $ca }};"#,
            b1.0
        ))
        .await;
    assert_eq!(superseded.len(), 1, "{superseded:?}");
    assert_eq!(closed_at(&fx, &b1).await, vec![mar15]);
    assert_eq!(graph_dt(&superseded[0]["ca"]), mar15, "supersession");

    let apr1 = dt("2026-04-01T00:00:00Z");
    fx.writer_stamping_at(apr1)
        .await
        .retract(
            &ctx_at("agent-1", dt("2026-03-20T00:00:00Z")),
            c1.clone(),
            None,
        )
        .await
        .unwrap();
    let retracted = retractions_of(&fx, &c1).await;
    assert_eq!(retracted.len(), 1, "{retracted:?}");
    assert_eq!(closed_at(&fx, &c1).await, vec![apr1]);
    assert_eq!(graph_dt(&retracted[0]["ca"]), apr1, "retraction");

    let may1 = dt("2026-05-01T00:00:00Z");
    fx.writer_stamping_at(may1)
        .await
        .contest(
            &ctx_at("agent-1", dt("2026-04-20T00:00:00Z")),
            &[b2.clone(), c2.clone()],
        )
        .await
        .unwrap();
    let contested = fx
        .raw_fetch(r#"match $c isa contradiction, has created-at $ca; fetch { "ca": $ca };"#)
        .await;
    assert_eq!(contested.len(), 1, "{contested:?}");
    assert_eq!(graph_dt(&contested[0]["ca"]), may1, "contradiction");

    let jun1 = dt("2026-06-01T00:00:00Z");
    fx.writer_stamping_at(jun1)
        .await
        .rests_on(
            &ctx_at("agent-1", dt("2026-05-20T00:00:00Z")),
            c2.clone(),
            std::slice::from_ref(&b2),
        )
        .await
        .unwrap();
    let rests = rests_on_edges(&fx, &c2).await;
    assert_eq!(rests.len(), 1, "{rests:?}");
    assert_eq!(graph_dt(&rests[0]["ca"]), jun1, "rests-on");
    fx.drop_db().await;
}

// ── Reads over intervals, and the link op's guards ───────────────────────────

/// Closes belief `id`'s currently believed rows at system time `at` and appends
/// `rows` (valid-from, valid-to) recorded from `at`, as a raw write.
async fn rewrite_rows(fx: &Fixture, id: &MemId, at: &str, rows: &[(&str, Option<&str>)]) {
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

#[tokio::test]
async fn believed_at_reads_current_knowledge_from_intervals() {
    let fx = Fixture::new().await;
    let (b1, b2, _) = late_world_change(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    let withdrawn = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "withdrawn later").await;
    fx.writer_stamping_at(dt("2026-05-01T00:00:00Z"))
        .await
        .retract(
            &ctx_at("agent-1", dt("2026-05-01T00:00:00Z")),
            withdrawn,
            None,
        )
        .await
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    for (at, want) in [
        ("2025-12-31T00:00:00Z", vec![]),
        ("2026-01-01T00:00:00Z", vec![b1.clone()]),
        ("2026-02-10T00:00:00Z", vec![b1.clone()]),
        ("2026-02-15T00:00:00Z", vec![b2.clone()]),
        ("2026-02-25T00:00:00Z", vec![b2.clone()]),
    ] {
        assert_eq!(
            w.believed_at(&ctx, dt(at)).await.unwrap(),
            want,
            "as now known, at {at}"
        );
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_agrees_with_holds_at() {
    let fx = Fixture::new().await;
    late_world_change(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    let withdrawn = assert_at(&w, "agent-1", "2026-01-10T00:00:00Z", "withdrawn").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-04-01T00:00:00Z")),
        withdrawn,
        None,
    )
    .await
    .unwrap();
    let worlds = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-01-10T00:00:00Z",
        "2026-02-14T23:59:59Z",
        "2026-02-15T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-15T00:00:00Z",
        "2026-04-01T00:00:00Z",
    ];
    let mut nonempty = 0;
    for vt in worlds {
        let vt = dt(vt);
        let scan = belief_ids(
            &fx,
            &format!("match let $b in believed-at({});", tql_dt(vt)),
        )
        .await;
        let held = belief_ids(
            &fx,
            &format!("match $b isa belief; true == holds-at($b, {});", tql_dt(vt)),
        )
        .await;
        assert_eq!(scan, held, "believed-at({vt}) is the beliefs holding then");
        nonempty += usize::from(!scan.is_empty());
    }
    assert!(nonempty > 0, "some points hold a belief");
    fx.drop_db().await;
}

/// The concept-ids of every belief titled `title`.
async fn titled(fx: &Fixture, title: &str) -> Vec<String> {
    belief_ids(fx, &format!(r#"match $b isa belief, has title "{title}";"#)).await
}

#[tokio::test]
async fn a_world_change_outside_the_old_window_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let later = assert_at(&w, "agent-1", "2026-03-01T00:00:00Z", "begins in march").await;
    let ended = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "ended in feb").await;
    rewrite_rows(
        &fx,
        &ended,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-02-01T00:00:00"))],
    )
    .await;
    let before = all_validity_rows(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    for (old, eff) in [
        (&later, "2026-01-15T00:00:00Z"),
        (&ended, "2026-03-01T00:00:00Z"),
        (&ended, "2026-02-01T00:00:00Z"),
    ] {
        let msg = storage_msg(
            w.supersede(
                &ctx_at("agent-1", dt(eff)),
                old.clone(),
                belief("successor", "agent-1", 0.8),
                "changed",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .expect_err("a world change outside the old window is refused"),
        );
        for want in [
            old.0.as_str(),
            "does not hold at the effective time",
            "use mode correction",
            "nothing was committed",
        ] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
        assert_eq!(belief_state(&fx, old).await, "asserted");
        assert_eq!(supersessions_of(&fx, old).await, 0);
    }
    assert_eq!(all_validity_rows(&fx).await, before, "no interval changed");
    assert!(titled(&fx, "successor").await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn a_close_stamped_before_an_open_row_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    let b = assert_at(
        &fx.writer_stamping_at(mar1).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "recorded on the later clock",
    )
    .await;
    let before = all_validity_rows(&fx).await;
    // A second handle on the database whose clock reads earlier.
    let early = fx.writer_stamping_at(dt("2026-02-01T00:00:00Z")).await;
    let refused = [
        early
            .retract(
                &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
                b.clone(),
                None,
            )
            .await
            .expect_err("a retract stamped before the open row is refused"),
        early
            .supersede(
                &ctx_at("agent-1", dt("2026-01-15T00:00:00Z")),
                b.clone(),
                belief("successor", "agent-1", 0.8),
                "changed",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .expect_err("a supersede stamped before the open row is refused"),
    ];
    for err in refused {
        let msg = storage_msg(err);
        for want in [
            b.0.as_str(),
            "was recorded after this write's clock (clock skew)",
            "nothing was committed",
        ] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
    }
    assert_eq!(all_validity_rows(&fx).await, before, "no interval changed");
    assert_eq!(belief_state(&fx, &b).await, "asserted");
    assert!(retractions_of(&fx, &b).await.is_empty());
    assert_eq!(supersessions_of(&fx, &b).await, 0);
    assert!(titled(&fx, "successor").await.is_empty());

    // A stamp equal to the open row's recorded-from is not skew.
    fx.writer_stamping_at(mar1)
        .await
        .retract(&ctx_at("agent-1", mar1), b.clone(), None)
        .await
        .expect("an equal stamp passes the skew guard");
    assert_eq!(closed_at(&fx, &b).await, vec![mar1]);
    fx.drop_db().await;
}

#[tokio::test]
async fn two_runs_in_one_process_never_trip_the_skew_guard() {
    use gecko_engine::db::write_stamp::StepClock;

    let fx = Fixture::new().await;
    // A clock that runs backwards between readings.
    let t = dt("2026-03-08T07:30:00Z");
    let clock = Arc::new(StepClock::new(vec![
        t + chrono::Duration::seconds(10),
        t,
        t + chrono::Duration::seconds(5),
        t + chrono::Duration::seconds(1),
    ]));
    let handle = fx
        .shared
        .lock()
        .await
        .graph_handle()
        .await
        .expect("graph handle")
        .with_clock(clock);
    let run = |h: gecko_engine::db::router::GraphHandle| {
        MemWriter::new(Arc::new(RouterGraphStore::from_handle(h)), None, None)
    };
    let (first, second) = (run(handle.clone()), run(handle));
    let jan1 = "2026-01-01T00:00:00Z";
    let b1 = assert_at(&first, "agent-1", jan1, "first run's view").await;
    let c = assert_at(&first, "agent-1", jan1, "first run's other view").await;
    second
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            b1.clone(),
            belief("second run's view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("a later run supersedes on the shared stamper");
    second
        .retract(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            c.clone(),
            None,
        )
        .await
        .expect("a later run retracts on the shared stamper");
    for id in [&b1, &c] {
        for (_, _, rf, rt) in validity_rows(&fx, id).await {
            if let Some(rt) = rt {
                assert!(rt > rf, "a closed row has a non-empty system window");
            }
        }
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn the_skew_refusal_does_not_reveal_an_invisible_belief() {
    let fx = Fixture::new().await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    let late = fx.writer_stamping_at(mar1).await;
    observe_as(&late, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = late
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let early = fx.writer_stamping_at(dt("2026-02-01T00:00:00Z")).await;
    let ctx = ctx_at("agent-b", dt("2026-01-15T00:00:00Z"));
    let missing = MemId::new("mem/bel/NOPE");
    let words = |id: &MemId, msg: String| msg.replace(&id.0, "<id>");
    let retract = |id: MemId| {
        let early = &early;
        let ctx = &ctx;
        async move { storage_msg(early.retract(ctx, id, None).await.expect_err("refused")) }
    };
    let supersede = |id: MemId| {
        let early = &early;
        let ctx = &ctx;
        async move {
            storage_msg(
                early
                    .supersede(
                        ctx,
                        id,
                        belief("takeover", "agent-b", 0.5),
                        "takeover",
                        SupersedeMode::WorldChange,
                    )
                    .await
                    .map(|s| s.id)
                    .expect_err("refused"),
            )
        }
    };
    let hidden = retract(private.clone()).await;
    assert!(
        hidden.contains("not a current belief visible to the caller"),
        "{hidden}"
    );
    assert!(!hidden.contains("clock skew"), "{hidden}");
    assert_eq!(
        words(&private, hidden),
        words(&missing, retract(missing.clone()).await),
        "a retract refusal does not reveal whether the belief exists"
    );
    let hidden = supersede(private.clone()).await;
    assert!(
        hidden.contains("not a current belief visible to the caller"),
        "{hidden}"
    );
    assert!(!hidden.contains("clock skew"), "{hidden}");
    assert_eq!(
        words(&private, hidden),
        words(&missing, supersede(missing.clone()).await),
        "a supersede refusal does not reveal whether the belief exists"
    );
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_sorts_by_the_answering_intervals_start() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let moved = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "held twice").await;
    let steady = assert_at(&w, "agent-1", "2026-02-01T00:00:00Z", "held since feb").await;
    // Learned on Mar 15: `moved` stopped holding on Mar 1 and held again from Apr 1.
    rewrite_rows(
        &fx,
        &moved,
        "2026-03-15T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-03-01T00:00:00")),
            ("2026-04-01T00:00:00", None),
        ],
    )
    .await;
    let run = dt("2026-06-01T00:00:00Z");
    let ctx = ctx_at("agent-1", run);
    let may1 = dt("2026-05-01T00:00:00Z");
    let now_known = vec![moved.clone(), steady.clone()];
    assert_eq!(
        w.believed_at(&ctx, may1).await.unwrap(),
        now_known,
        "now known: moved holds from Apr 1, steady from Feb 1"
    );
    assert_eq!(recall_as_of(&w, "agent-1", run, may1, 5).await, now_known);
    assert_eq!(
        w.believed_as_of(&ctx, may1, dt("2026-03-01T00:00:00Z"))
            .await
            .unwrap(),
        vec![steady.clone(), moved.clone()],
        "as recorded on Mar 1, moved held from Jan 1"
    );
    assert_eq!(
        w.believed_as_of(&ctx, may1, dt("2026-04-01T00:00:00Z"))
            .await
            .unwrap(),
        now_known,
        "as recorded on Apr 1, moved held from Apr 1"
    );
    fx.drop_db().await;
}

/// A belief's state and its currently believed windows (valid-from, valid-to).
type StateAndWindows = (String, Vec<(DateTime, Option<DateTime>)>);

/// Every belief's state and currently believed windows, by concept-id.
async fn states_and_current_windows(fx: &Fixture) -> BTreeMap<String, StateAndWindows> {
    let mut out: BTreeMap<String, StateAndWindows> = fx
        .raw_fetch(
            r#"match $b isa belief, has concept-id $id, has belief-state $s;
               fetch { "id": $id, "s": $s };"#,
        )
        .await
        .iter()
        .map(|d| {
            (
                d["id"].as_str().unwrap().to_string(),
                (d["s"].as_str().unwrap().to_string(), Vec::new()),
            )
        })
        .collect();
    for (id, (vf, vt, _, rt)) in all_validity_rows(fx).await {
        if rt.is_none() {
            out.get_mut(&id).expect("a row's belief").1.push((vf, vt));
        }
    }
    out
}

/// Checks every belief against the belief-state table: an asserted belief has a
/// currently believed row; a corrected or retracted one has none; one superseded by
/// a world change at `eff` (in `world_changes`) has current rows ending at or before
/// it. "contested" is never written.
async fn check_belief_states(fx: &Fixture, world_changes: &BTreeMap<String, DateTime>) {
    for (id, (state, windows)) in states_and_current_windows(fx).await {
        match state.as_str() {
            "asserted" => assert!(!windows.is_empty(), "asserted {id} has no current row"),
            "superseded" => match world_changes.get(&id) {
                Some(eff) => assert!(
                    windows
                        .iter()
                        .all(|(_, vt)| vt.is_some_and(|vt| vt <= *eff)),
                    "{id}, superseded at {eff}, still holds after it: {windows:?}"
                ),
                None => assert!(windows.is_empty(), "corrected {id}: {windows:?}"),
            },
            "retracted" => assert!(windows.is_empty(), "retracted {id}: {windows:?}"),
            other => panic!("{id} has state {other}"),
        }
    }
}

#[tokio::test]
async fn belief_state_tracks_intervals() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = "2026-01-01T00:00:00Z";
    let mut changes = BTreeMap::new();
    let mut ids = Vec::new();
    for text in ["changes", "corrected", "withdrawn", "disputed", "disputing"] {
        ids.push(assert_at(&w, "agent-1", jan1, text).await);
        check_belief_states(&fx, &changes).await;
    }
    let mar1 = dt("2026-03-01T00:00:00Z");
    w.supersede(
        &ctx_at("agent-1", mar1),
        ids[0].clone(),
        belief("changed", "agent-1", 0.8),
        "world change",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    changes.insert(ids[0].0.clone(), mar1);
    check_belief_states(&fx, &changes).await;
    w.supersede(
        &ctx_at("agent-1", dt(jan1)),
        ids[1].clone(),
        belief("correct", "agent-1", 0.8),
        "same instant",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    check_belief_states(&fx, &changes).await;
    w.retract(&ctx_at("agent-1", mar1), ids[2].clone(), None)
        .await
        .unwrap();
    check_belief_states(&fx, &changes).await;
    w.contest(&ctx_at("agent-1", mar1), &[ids[3].clone(), ids[4].clone()])
        .await
        .unwrap();
    check_belief_states(&fx, &changes).await;
    let states = states_and_current_windows(&fx).await;
    let state = |id: &MemId| states[&id.0].0.clone();
    assert_eq!(
        [&ids[0], &ids[1], &ids[2], &ids[3], &ids[4]].map(state),
        [
            "superseded",
            "superseded",
            "retracted",
            "asserted",
            "asserted"
        ],
        "contest leaves belief-state alone"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn index_membership_follows_current_intervals_not_state() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = "2026-01-01T00:00:00Z";
    let held = assert_at(&w, "agent-1", jan1, "held").await;
    let future = assert_at(&w, "agent-1", jan1, "future").await;
    rewrite_rows(
        &fx,
        &future,
        "2026-01-02T00:00:00",
        &[("2099-01-01T00:00:00", None)],
    )
    .await;
    let ended = assert_at(&w, "agent-1", jan1, "ended").await;
    rewrite_rows(
        &fx,
        &ended,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-02-01T00:00:00"))],
    )
    .await;
    let ends_later = assert_at(&w, "agent-1", jan1, "ends later").await;
    rewrite_rows(
        &fx,
        &ends_later,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2099-01-01T00:00:00"))],
    )
    .await;
    let labelled_superseded = assert_at(&w, "agent-1", jan1, "labelled superseded").await;
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           update $b has belief-state "superseded";"#,
        labelled_superseded.0
    ))
    .await;
    let closed = assert_at(&w, "agent-1", jan1, "closed but asserted").await;
    rewrite_rows(&fx, &closed, "2026-01-02T00:00:00", &[]).await;
    let retracted = assert_at(&w, "agent-1", jan1, "retracted").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        retracted,
        None,
    )
    .await
    .unwrap();
    let changed = assert_at(&w, "agent-1", jan1, "changed").await;
    let successor = w
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            changed,
            belief("successor", "agent-1", 0.8),
            "world change",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let members: BTreeSet<MemId> = w
        .enumerate_current_state_embeddables()
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _, _)| MemId(id.0))
        .filter(|id| id.0.starts_with("mem/bel/"))
        .collect();
    assert_eq!(
        members,
        BTreeSet::from([held, future, ends_later, labelled_superseded, successor]),
        "a belief is indexed while a current interval has not ended"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_belief_with_several_current_intervals_is_enumerated_once_from_its_earliest_start() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let split = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "split").await;
    rewrite_rows(
        &fx,
        &split,
        "2026-01-02T00:00:00",
        &[
            ("2098-01-01T00:00:00", None),
            ("2026-01-01T00:00:00", Some("2098-01-01T00:00:00")),
        ],
    )
    .await;
    let starts: Vec<DateTime> = w
        .enumerate_current_state_embeddables()
        .await
        .unwrap()
        .into_iter()
        .filter(|(id, _, _)| id.0 == split.0)
        .map(|(_, _, meta)| meta.valid_from)
        .collect();
    assert_eq!(starts, vec![dt("2026-01-01T00:00:00Z")]);
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_blast_radius_counts_a_dependent_that_still_holds() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let root = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "root").await;
    let derive = |text: &'static str| {
        let (w, jan1, root) = (&w, &jan1, &root);
        async move {
            w.assert_belief(
                jan1,
                belief(text, "agent-1", 0.6),
                std::slice::from_ref(root),
                DerivationMethod::TypeJoin,
            )
            .await
            .unwrap()
        }
    };
    let changes_later = derive("changes in march").await;
    let corrected = derive("corrected").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        changes_later.clone(),
        belief("changed in march", "agent-1", 0.6),
        "changes on mar 1",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    w.supersede(
        &jan1,
        corrected.clone(),
        belief("correct", "agent-1", 0.6),
        "wrong all along",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let radius = w
        .retract(&ctx_at("agent-1", dt("2026-02-01T00:00:00Z")), root, None)
        .await
        .unwrap();
    assert_eq!(
        radius,
        vec![changes_later],
        "a dependent superseded from Mar 1 still holds on Feb 1; a corrected one does not"
    );
    fx.drop_db().await;
}

/// How long a racer waits for the other, and the racers for their outcomes, before the
/// test fails instead of hanging.
const RACE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A rendezvous of `parties` threads that panics when they do not all arrive within
/// [`RACE_TIMEOUT`].
struct Rendezvous {
    parties: usize,
    arrived: std::sync::Mutex<usize>,
    all_arrived: std::sync::Condvar,
}

impl Rendezvous {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            arrived: std::sync::Mutex::new(0),
            all_arrived: std::sync::Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut arrived = self.arrived.lock().unwrap_or_else(|e| e.into_inner());
        *arrived += 1;
        self.all_arrived.notify_all();
        let (_arrived, waited) = self
            .all_arrived
            .wait_timeout_while(arrived, RACE_TIMEOUT, |n| *n < self.parties)
            .unwrap_or_else(|e| e.into_inner());
        assert!(
            !waited.timed_out(),
            "a racer never opened its write transaction"
        );
    }
}

/// A write clock whose first reading waits until every racer has opened its write
/// transaction. The stamp is read after a store opens its transaction and before it
/// writes, so each racer's transaction is open before any racer writes or commits.
struct RendezvousClock {
    rendezvous: Arc<Rendezvous>,
    waited: AtomicBool,
}

impl gecko_engine::db::write_stamp::WriteClock for RendezvousClock {
    fn now(&self) -> DateTime {
        if !self.waited.swap(true, Ordering::SeqCst) {
            self.rendezvous.wait();
        }
        chrono::Utc::now()
    }
}

/// Two writers over the database of `fx`, each on its own router, so they share no
/// write gate, and whose write transactions overlap.
async fn racing_writers(fx: &Fixture) -> (MemWriter, MemWriter) {
    let rendezvous = Arc::new(Rendezvous::new(2));
    let mut writers = Vec::new();
    for _ in 0..2 {
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: fx.name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        let handle = router
            .graph_handle()
            .await
            .expect("graph handle")
            .with_clock(Arc::new(RendezvousClock {
                rendezvous: rendezvous.clone(),
                waited: AtomicBool::new(false),
            }));
        writers.push(MemWriter::new(
            Arc::new(RouterGraphStore::from_handle(handle)),
            None,
            None,
        ));
    }
    let second = writers.pop().expect("second writer");
    (writers.pop().expect("first writer"), second)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_racing_supersedes_commit_one() {
    let fx = Fixture::new().await;
    let setup = fx.writer(None, None);
    let old = assert_at(&setup, "agent-1", "2026-01-01T00:00:00Z", "contested").await;
    let (a, b) = racing_writers(&fx).await;
    let supersede = |w: MemWriter, text: &'static str, old: MemId| {
        tokio::spawn(async move {
            w.supersede(
                &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
                old,
                belief(text, "agent-1", 0.8),
                "revised",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
        })
    };
    let (ra, rb) = tokio::time::timeout(RACE_TIMEOUT * 2, async {
        tokio::join!(
            supersede(a, "left", old.clone()),
            supersede(b, "right", old.clone())
        )
    })
    .await
    .expect("both racers finish");
    let outcomes = [ra.expect("task"), rb.expect("task")];
    assert_eq!(
        outcomes.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one racing supersede commits: {outcomes:?}"
    );
    let rows = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             $s isa supersession, links (superseded: $o); \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "exactly one supersession of the belief");
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_racing_supersede_and_retract_commit_one() {
    let fx = Fixture::new().await;
    let setup = fx.writer(None, None);
    let old = assert_at(&setup, "agent-1", "2026-01-01T00:00:00Z", "contested").await;
    let (a, b) = racing_writers(&fx).await;
    let ctx = ctx_at("agent-1", dt("2026-03-01T00:00:00Z"));
    let supersede = {
        let (ctx, old) = (ctx.clone(), old.clone());
        tokio::spawn(async move {
            a.supersede(
                &ctx,
                old,
                belief("revised", "agent-1", 0.8),
                "revised",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .map(|_| ())
        })
    };
    let retract = {
        let old = old.clone();
        tokio::spawn(async move { b.retract(&ctx, old, Some("withdrawn")).await.map(|_| ()) })
    };
    let (rs, rr) =
        tokio::time::timeout(RACE_TIMEOUT * 2, async { tokio::join!(supersede, retract) })
            .await
            .expect("both racers finish");
    let outcomes = [rs.expect("task"), rr.expect("task")];
    assert_eq!(
        outcomes.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one of a racing supersede and retract commits: {outcomes:?}"
    );
    let ending_edges = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             {{ $e isa supersession, links (superseded: $o); }} or \
             {{ $e isa retraction, links (retracted: $o); }}; \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(ending_edges.len(), 1, "exactly one ending edge");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_second_supersession_of_one_belief_is_refused_at_commit() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "old").await;
    let first = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first").await;
    let second = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "second").await;
    let supersede_by = |by: &MemId| {
        format!(
            "match $o isa belief, has concept-id \"{}\"; $n isa belief, has concept-id \"{}\"; \
             insert supersession (superseded: $o, superseding: $n), \
                    has created-at 2026-03-01T00:00:00;",
            old.0, by.0
        )
    };
    let commit = |tql: String| {
        let shared = fx.shared.clone();
        async move {
            let mut router = shared.lock().await;
            let tx = router.begin_write().await.expect("write tx");
            tx.query(&tql).await.map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())
        }
    };
    commit(supersede_by(&first))
        .await
        .expect("the first supersession commits");
    let err = commit(supersede_by(&second))
        .await
        .expect_err("a second supersession of the same belief is refused");
    assert!(
        err.contains("superseded") || err.contains("supersession"),
        "the refusal names the superseded role: {err}"
    );
    let rows = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             $s isa supersession, links (superseded: $o); \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "exactly one supersession of the belief");
    fx.drop_db().await;
}
