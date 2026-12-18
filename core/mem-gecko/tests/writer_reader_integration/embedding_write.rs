//! Belief embeddings: each belief write carries its `belief-embedding` and
//! `embedding-model` in the belief's own transaction, and retract and supersede drop
//! the old belief's pair in theirs.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use gecko_extension_api::{
    BeliefDraft, DateTime, DerivationMethod, Embedder, Entrenchment, EpistemicError,
    EpistemicWriter, MemId, SupersedeMode,
};
use gecko_semantic_index::StubEmbedder;
use mem_gecko::MemWriter;

use super::support::{
    Fixture, belief, belief_ent, belief_state, ctx_at, dt, rewrite_rows, tql_dt, validity_rows,
};

/// The width of a stored belief embedding.
const DIM: usize = 1024;

/// The stored `(belief-embedding, embedding-model)` of belief `id`; each is `None`
/// when absent.
async fn pair_of(fx: &Fixture, id: &MemId) -> (Option<Vec<f64>>, Option<String>) {
    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
               fetch {{ "e": $b.belief-embedding, "m": $b.embedding-model }};"#,
            id.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let e = rows[0]["e"]
        .as_array()
        .map(|a| a.iter().map(|x| x.as_f64().unwrap()).collect());
    let m = rows[0]["m"].as_str().map(str::to_string);
    (e, m)
}

/// Asserts belief `id` holds a 1024-component embedding from the stub model.
async fn assert_embedded(fx: &Fixture, id: &MemId) {
    let (e, m) = pair_of(fx, id).await;
    let e = e.unwrap_or_else(|| panic!("{} has no belief-embedding", id.0));
    assert_eq!(e.len(), DIM, "{}", id.0);
    assert_eq!(m.as_deref(), Some("stub-hash-v1@1024"), "{}", id.0);
}

/// Asserts belief `id` holds neither attribute of the pair.
async fn assert_unembedded(fx: &Fixture, id: &MemId) {
    let (e, m) = pair_of(fx, id).await;
    assert!(
        e.is_none() && m.is_none(),
        "{} holds an embedding pair: {m:?}",
        id.0
    );
}

fn stub_writer(fx: &Fixture) -> MemWriter {
    fx.writer(Some(Arc::new(StubEmbedder::new(DIM))), None)
}

/// An embedder whose every document embeds as `v`, or fails when `v` is `None`.
struct FixedEmbedder(Option<Vec<f32>>);

impl Embedder for FixedEmbedder {
    fn model_id(&self) -> &str {
        "fixed"
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_document(t)
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0
            .clone()
            .ok_or_else(|| EpistemicError::Index("the embedder failed".into()))
    }
}

/// An embedder that is never ready. Asked to embed anyway, it records that and
/// panics; the writer's blocking task would swallow the panic, so the flag is what a
/// test reads.
#[derive(Default)]
struct NotReadyEmbedder {
    asked: AtomicBool,
}

impl Embedder for NotReadyEmbedder {
    fn model_id(&self) -> &str {
        "not-ready"
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.asked.store(true, Ordering::SeqCst);
        panic!("a not-ready embedder was asked to embed a query")
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.asked.store(true, Ordering::SeqCst);
        panic!("a not-ready embedder was asked to embed a document")
    }
    fn is_ready(&self) -> bool {
        false
    }
}

/// The stub embedder, counting the documents it embeds.
struct CountingEmbedder {
    inner: StubEmbedder,
    calls: AtomicUsize,
}

impl Embedder for CountingEmbedder {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }
    fn dim(&self) -> usize {
        self.inner.dim()
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.inner.embed_query(t)
    }
    fn embed_document(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.embed_document(t)
    }
}

async fn assert_human(w: &MemWriter, at: &str, draft: BeliefDraft) -> MemId {
    w.assert_belief(
        &ctx_at("agent-1", dt(at)),
        draft,
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

/// A whole second `days` days from the wall clock, which the write stamp follows.
fn days_from_now(days: i64) -> DateTime {
    use chrono::SubsecRound;
    (chrono::Utc::now() + chrono::Duration::days(days)).trunc_subsecs(0)
}

#[tokio::test]
async fn an_asserted_belief_carries_its_embedding_and_model() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let b = assert_human(
        &w,
        "2026-01-01T00:00:00Z",
        belief("host x is internal", 0.8),
    )
    .await;
    assert_embedded(&fx, &b).await;
    fx.drop_db().await;
}

#[tokio::test]
async fn an_unembeddable_belief_commits_without_an_embedding() {
    let fx = Fixture::new().await;
    let mut nan = vec![0.0f32; DIM];
    nan[0] = 1.0;
    nan[7] = f32::NAN;
    let mut narrow = vec![0.0f32; 512];
    narrow[0] = 1.0;
    let doubles = [
        ("zero", Some(vec![0.0f32; DIM])),
        ("nan", Some(nan)),
        ("narrow", Some(narrow)),
        ("failing", None),
    ];
    for (name, v) in doubles {
        let w = fx.writer(Some(Arc::new(FixedEmbedder(v))), None);
        let b = assert_human(&w, "2026-01-01T00:00:00Z", belief(name, 0.8)).await;
        assert_eq!(belief_state(&fx, &b).await, "asserted", "{name}");
        assert_unembedded(&fx, &b).await;
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn a_not_ready_embedder_is_never_asked_to_embed() {
    let fx = Fixture::new().await;
    let embedder = Arc::new(NotReadyEmbedder::default());
    let w = fx.writer(Some(embedder.clone()), None);
    let b = assert_human(&w, "2026-01-01T00:00:00Z", belief("no model yet", 0.8)).await;
    assert_eq!(belief_state(&fx, &b).await, "asserted");
    assert_unembedded(&fx, &b).await;
    assert!(!embedder.asked.load(Ordering::SeqCst), "embed was called");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_refused_write_never_embeds() {
    let fx = Fixture::new().await;
    let old = assert_human(
        &fx.writer(None, None),
        "2026-01-01T00:00:00Z",
        belief_ent("an axiom", 0.8, Entrenchment::Axiom),
    )
    .await;
    let counting = Arc::new(CountingEmbedder {
        inner: StubEmbedder::new(DIM),
        calls: AtomicUsize::new(0),
    });
    let w = fx.writer(Some(counting.clone()), None);
    let ctx = ctx_at("agent-1", dt("2026-02-01T00:00:00Z"));

    // An LLM synthesis may not claim the axiom tier: `precheck_assert` refuses it.
    let over = w
        .assert_belief(
            &ctx,
            belief_ent("over the ceiling", 0.5, Entrenchment::Axiom),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("an over-ceiling tier is refused");
    assert!(
        matches!(over, EpistemicError::EntrenchmentViolation(_)),
        "{over:?}"
    );

    // An llm belief may not supersede an axiom (invariant 7): `plan_supersede` refuses it.
    let weaker = w
        .supersede(
            &ctx,
            old.clone(),
            belief_ent("weaker", 0.5, Entrenchment::Llm),
            "revised",
            SupersedeMode::Correction,
        )
        .await
        .map(|s| s.id)
        .expect_err("a weaker successor is refused");
    assert!(
        matches!(weaker, EpistemicError::EntrenchmentViolation(_)),
        "{weaker:?}"
    );

    assert_eq!(counting.calls.load(Ordering::SeqCst), 0);
    fx.drop_db().await;
}

#[tokio::test]
async fn an_already_ended_belief_is_not_embedded() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let ended = BeliefDraft {
        valid_from: Some(dt("2026-01-01T00:00:00Z")),
        valid_to: Some(dt("2026-02-01T00:00:00Z")),
        ..belief("held in january", 0.8)
    };
    let b = assert_human(&w, "2026-01-01T00:00:00Z", ended).await;
    assert_eq!(belief_state(&fx, &b).await, "asserted");
    assert_unembedded(&fx, &b).await;
    fx.drop_db().await;
}

/// Retract does not cascade: only the retracted belief loses its pair, and a belief
/// derived from it, reported in its blast radius, stays asserted and keeps its pair.
#[tokio::test]
async fn retract_drops_the_pair() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let root = assert_human(&w, "2026-01-01T00:00:00Z", belief("root", 0.8)).await;
    let derived = w
        .assert_belief(
            &ctx,
            belief("derived from root", 0.6),
            std::slice::from_ref(&root),
            DerivationMethod::TypeJoin,
        )
        .await
        .unwrap();
    assert_embedded(&fx, &root).await;
    assert_embedded(&fx, &derived).await;

    let radius = w.retract(&ctx, root.clone(), None).await.unwrap();
    assert_eq!(radius, vec![derived.clone()]);
    assert_eq!(belief_state(&fx, &root).await, "retracted");
    assert_unembedded(&fx, &root).await;
    assert_eq!(belief_state(&fx, &derived).await, "asserted");
    assert_embedded(&fx, &derived).await;
    fx.drop_db().await;
}

#[tokio::test]
async fn an_immediate_supersede_moves_the_embedding() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // A correction.
    let old = assert_human(&w, "2026-01-01T00:00:00Z", belief("first view", 0.8)).await;
    let done = w
        .supersede(
            &ctx,
            old.clone(),
            belief("corrected view", 0.8),
            "wrong",
            SupersedeMode::Correction,
        )
        .await
        .unwrap();
    assert_eq!(done.mode, SupersedeMode::Correction);
    assert_unembedded(&fx, &old).await;
    assert_embedded(&fx, &done.id).await;

    // A world change at old's own start keeps no row: a downgraded correction.
    let old = assert_human(&w, "2026-01-01T00:00:00Z", belief("second view", 0.8)).await;
    let done = w
        .supersede(
            &ctx,
            old.clone(),
            belief("changed from the start", 0.8),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(done.mode, SupersedeMode::Correction, "downgraded");
    assert_unembedded(&fx, &old).await;
    assert_embedded(&fx, &done.id).await;
    fx.drop_db().await;
}

/// A world change that takes effect in the future leaves old current until then, so
/// old keeps its pair.
#[tokio::test]
async fn a_future_world_change_keeps_the_old_embedding() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let old = assert_human(
        &w,
        "2026-01-01T00:00:00Z",
        belief("host x is internal", 0.8),
    )
    .await;
    let done = w
        .supersede(
            &ctx_at("agent-1", days_from_now(30)),
            old.clone(),
            belief("host x will be internet-facing", 0.8),
            "migration scheduled",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(done.mode, SupersedeMode::WorldChange);
    assert_embedded(&fx, &old).await;
    assert_embedded(&fx, &done.id).await;
    fx.drop_db().await;
}

/// Old holds an ended `[t0, t1)` and a future `[eff, open)`; a world change at `eff`
/// keeps only the ended row, so old is no longer current and loses its pair, though
/// `eff` itself lies in the future.
#[tokio::test]
async fn a_world_change_keeping_only_ended_rows_drops_the_pair() {
    let fx = Fixture::new().await;
    let w = stub_writer(&fx);
    let old = assert_human(&w, "2026-01-01T00:00:00Z", belief("two spells", 0.8)).await;
    let eff = days_from_now(30);
    let eff_text = tql_dt(eff);
    rewrite_rows(
        &fx,
        &old,
        "2026-01-10T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            (eff_text.as_str(), None),
        ],
    )
    .await;
    assert_embedded(&fx, &old).await;
    let done = w
        .supersede(
            &ctx_at("agent-1", eff),
            old.clone(),
            belief("changed", 0.8),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(done.mode, SupersedeMode::WorldChange);
    let open: Vec<_> = validity_rows(&fx, &old)
        .await
        .into_iter()
        .filter(|r| r.3.is_none())
        .map(|r| (r.0, r.1))
        .collect();
    assert_eq!(
        open,
        vec![(dt("2026-01-01T00:00:00Z"), Some(dt("2026-02-01T00:00:00Z")))]
    );
    assert_unembedded(&fx, &old).await;
    assert_embedded(&fx, &done.id).await;
    fx.drop_db().await;
}
