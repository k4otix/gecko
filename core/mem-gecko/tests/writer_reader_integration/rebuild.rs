//! The needs-rebuild count and the rebuild: every live belief ends holding an
//! embedding from the configured model, and every belief that is no longer live
//! ends holding none. "Live" is a currently believed `belief-validity` row not ended
//! at now, whatever the belief-state.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::{
    ContextBudget, DateTime, Embedder, EpistemicError, EpistemicReader, EpistemicWriter,
    GraphReader, GraphStore, GraphValue, GraphWrite, MemId, RecallQuery, SupersedeMode,
};
use gecko_semantic_index::StubEmbedder;
use mem_gecko::{EmbeddingRebuild, EmbeddingStatus, MemWriter};

use super::support::{Fixture, assert_at, belief, ctx_at, dt, rewrite_rows, stub_embedder_as};

/// The width of a stored belief embedding.
const DIM: usize = 1024;

/// When the beliefs of these tests are written.
const JAN1: &str = "2026-01-01T00:00:00Z";

fn stub() -> Arc<dyn Embedder> {
    Arc::new(StubEmbedder::new(DIM))
}

/// The id of the model the stub embedder stamps.
fn stub_model() -> String {
    StubEmbedder::new(DIM).model_id().to_string()
}

fn status(missing: u64, mismatched: u64, stale: u64) -> EmbeddingStatus {
    EmbeddingStatus {
        missing,
        mismatched,
        stale,
    }
}

fn rebuilt(reembedded: u64, pruned: u64, failures: u64) -> EmbeddingRebuild {
    EmbeddingRebuild {
        reembedded,
        pruned,
        failures,
    }
}

/// The stored `(belief-embedding, embedding-model)` of belief `id`.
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
    (e, rows[0]["m"].as_str().map(str::to_string))
}

/// The model of belief `id`'s embedding, `None` when it holds no pair; asserts the
/// two attributes are held together.
async fn model_of(fx: &Fixture, id: &MemId) -> Option<String> {
    let (e, m) = pair_of(fx, id).await;
    assert_eq!(e.is_some(), m.is_some(), "{}: a half pair", id.0);
    m
}

/// The concept-ids of the beliefs holding an embedding pair.
async fn embedded_ids(fx: &Fixture) -> BTreeSet<String> {
    fx.raw_fetch(
        r#"match $b isa belief, has concept-id $id, has belief-embedding $e;
           fetch { "id": $id };"#,
    )
    .await
    .iter()
    .map(|d| d["id"].as_str().unwrap().to_string())
    .collect()
}

/// Gives belief `id` the pair `(v, model)` directly, whatever its state.
async fn plant_pair(fx: &Fixture, id: &MemId, v: Vec<f32>, model: &str) {
    let store = RouterGraphStore::new(fx.shared.clone());
    let op = GraphWrite::single(
        format!(
            "given $id: string, $e: vector({}, \"float32\"), $m: string;
             match $b isa belief, has concept-id $bc; $bc == $id;
             update $b has belief-embedding == $e, has embedding-model == $m;",
            v.len()
        ),
        vec!["id".into(), "e".into(), "m".into()],
        vec![
            GraphValue::String(id.0.clone()),
            GraphValue::Vector(v),
            GraphValue::String(model.into()),
        ],
    )
    .expecting(1);
    store.write(&[op]).await.expect("the pair is planted");
}

/// A unit vector along axis `i`.
fn axis(i: usize) -> Vec<f32> {
    let mut v = vec![0.0; DIM];
    v[i] = 1.0;
    v
}

async fn recalled(w: &MemWriter, k: usize) -> BTreeSet<MemId> {
    w.recall(
        &ctx_at("agent-1", dt("2026-01-02T00:00:00Z")),
        RecallQuery::now("anything at all"),
        ContextBudget { max_chunks: k },
    )
    .await
    .expect("recall")
    .into_iter()
    .map(|c| c.id)
    .collect()
}

#[tokio::test]
async fn rebuild_fills_missing_and_mismatched() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    let mut ids = Vec::new();
    for text in ["first fact", "second fact", "third fact"] {
        ids.push(assert_at(&bare, "agent-1", JAN1, text).await);
    }
    let other = fx.writer(Some(stub_embedder_as("other@1")));
    let foreign = assert_at(&other, "agent-1", JAN1, "a foreign fact").await;
    assert_eq!(model_of(&fx, &foreign).await.as_deref(), Some("other@1"));
    ids.push(foreign);

    let w = fx.writer(Some(stub()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(3, 1, 0)
    );
    assert!(
        w.embedding_status(&stub_model())
            .await
            .unwrap()
            .needs_rebuild()
    );
    assert!(
        recalled(&w, 10).await.is_empty(),
        "nothing is recallable yet"
    );

    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(4, 0, 0));
    let after = w.embedding_status(&stub_model()).await.unwrap();
    assert_eq!(after, status(0, 0, 0));
    assert!(!after.needs_rebuild());
    for id in &ids {
        assert_eq!(model_of(&fx, id).await, Some(stub_model()), "{}", id.0);
    }
    assert_eq!(recalled(&w, 10).await, ids.into_iter().collect());
    fx.drop_db().await;
}

/// Liveness follows a belief's current intervals, not its state: a belief whose
/// current rows have all ended, or that holds none, is not live, and one with a
/// current row not yet ended is live whatever its belief-state. A belief with several
/// current rows counts once.
#[tokio::test]
async fn liveness_follows_current_intervals_not_state() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let held = assert_at(&w, "agent-1", JAN1, "held").await;
    let future = assert_at(&w, "agent-1", JAN1, "future").await;
    rewrite_rows(
        &fx,
        &future,
        "2026-01-02T00:00:00",
        &[("2099-01-01T00:00:00", None)],
    )
    .await;
    let ended = assert_at(&w, "agent-1", JAN1, "ended").await;
    rewrite_rows(
        &fx,
        &ended,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-02-01T00:00:00"))],
    )
    .await;
    let ends_later = assert_at(&w, "agent-1", JAN1, "ends later").await;
    rewrite_rows(
        &fx,
        &ends_later,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2099-01-01T00:00:00"))],
    )
    .await;
    let split = assert_at(&w, "agent-1", JAN1, "split").await;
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
    let labelled_superseded = assert_at(&w, "agent-1", JAN1, "labelled superseded").await;
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           update $b has belief-state "superseded";"#,
        labelled_superseded.0
    ))
    .await;
    let closed = assert_at(&w, "agent-1", JAN1, "closed but asserted").await;
    rewrite_rows(&fx, &closed, "2026-01-02T00:00:00", &[]).await;
    let retracted = assert_at(&w, "agent-1", JAN1, "retracted").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        retracted,
        None,
    )
    .await
    .unwrap();
    let changed = assert_at(&w, "agent-1", JAN1, "changed").await;
    let successor = w
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            changed,
            belief("successor", 0.8),
            "world change",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let live: BTreeSet<String> = [
        held,
        future,
        ends_later,
        split,
        labelled_superseded,
        successor,
    ]
    .into_iter()
    .map(|id| id.0)
    .collect();
    let w = fx.writer(Some(stub()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(live.len() as u64, 0, 0),
        "only the live beliefs are missing an embedding"
    );
    assert_eq!(
        w.rebuild_embeddings(false).await.unwrap(),
        rebuilt(live.len() as u64, 0, 0)
    );
    assert_eq!(embedded_ids(&fx).await, live);
    assert_eq!(model_of(&fx, &ended).await, None);
    fx.drop_db().await;
}

/// A future-effective world change flips old to superseded, but old stays live until
/// the change takes effect, so a rebuild re-embeds it.
#[tokio::test]
async fn rebuild_reembeds_a_superseded_but_live_belief() {
    use chrono::SubsecRound;
    let fx = Fixture::new().await;
    let other = fx.writer(Some(stub_embedder_as("other@1")));
    let old = assert_at(&other, "agent-1", JAN1, "host x is internal").await;
    let eff: DateTime = (chrono::Utc::now() + chrono::Duration::days(30)).trunc_subsecs(0);
    let new = other
        .supersede(
            &ctx_at("agent-1", eff),
            old.clone(),
            belief("host x will be internet-facing", 0.8),
            "migration scheduled",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    assert_eq!(super::support::belief_state(&fx, &old).await, "superseded");
    assert_eq!(model_of(&fx, &old).await.as_deref(), Some("other@1"));

    let w = fx.writer(Some(stub()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 2, 0)
    );
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(2, 0, 0));
    assert_eq!(model_of(&fx, &old).await, Some(stub_model()));
    assert_eq!(model_of(&fx, &new).await, Some(stub_model()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 0)
    );
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(0, 0, 0));
    fx.drop_db().await;
}

/// A pair left on a retracted belief, or on one whose current row was closed, is
/// stale and pruned.
#[tokio::test]
async fn rebuild_prunes_stale_pairs() {
    let fx = Fixture::new().await;
    let w = fx.writer(Some(stub()));
    let kept = assert_at(&w, "agent-1", JAN1, "kept").await;
    let retracted = assert_at(&w, "agent-1", JAN1, "retracted").await;
    w.retract(&ctx_at("agent-1", dt(JAN1)), retracted.clone(), None)
        .await
        .unwrap();
    assert_eq!(model_of(&fx, &retracted).await, None);
    plant_pair(&fx, &retracted, axis(0), &stub_model()).await;
    let closed = assert_at(&w, "agent-1", JAN1, "closed but asserted").await;
    rewrite_rows(&fx, &closed, "2026-01-02T00:00:00", &[]).await;
    assert_eq!(model_of(&fx, &closed).await, Some(stub_model()));

    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 2)
    );
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(0, 2, 0));
    assert_eq!(model_of(&fx, &retracted).await, None);
    assert_eq!(model_of(&fx, &closed).await, None);
    assert_eq!(model_of(&fx, &kept).await, Some(stub_model()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 0)
    );
    fx.drop_db().await;
}

/// More beliefs than one rebuild batch holds are all rebuilt, with and without force.
#[tokio::test]
async fn rebuild_walks_every_batch() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    let n = 70;
    for i in 0..n {
        assert_at(&bare, "agent-1", JAN1, &format!("fact number {i}")).await;
    }
    let w = fx.writer(Some(stub()));
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(n, 0, 0));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 0)
    );
    assert_eq!(w.rebuild_embeddings(true).await.unwrap(), rebuilt(n, 0, 0));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_second_rebuild_is_a_no_op() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    let a = assert_at(&bare, "agent-1", JAN1, "a").await;
    let b = assert_at(&bare, "agent-1", JAN1, "b").await;
    let w = fx.writer(Some(stub()));
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(2, 0, 0));
    let first = (pair_of(&fx, &a).await, pair_of(&fx, &b).await);
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(0, 0, 0));
    assert_eq!((pair_of(&fx, &a).await, pair_of(&fx, &b).await), first);
    fx.drop_db().await;
}

#[tokio::test]
async fn force_reembeds_every_live_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(Some(stub()));
    let a = assert_at(&w, "agent-1", JAN1, "alpha").await;
    let b = assert_at(&w, "agent-1", JAN1, "beta").await;
    let gone = assert_at(&w, "agent-1", JAN1, "gone").await;
    w.retract(&ctx_at("agent-1", dt(JAN1)), gone.clone(), None)
        .await
        .unwrap();
    let expected = pair_of(&fx, &a).await;
    plant_pair(&fx, &a, axis(3), &stub_model()).await;
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 0),
        "a wrong vector under the right model is not counted"
    );
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(0, 0, 0));

    assert_eq!(w.rebuild_embeddings(true).await.unwrap(), rebuilt(2, 0, 0));
    assert_eq!(pair_of(&fx, &a).await, expected, "force re-embedded alpha");
    assert_eq!(model_of(&fx, &b).await, Some(stub_model()));
    assert_eq!(model_of(&fx, &gone).await, None);
    fx.drop_db().await;
}

/// A store that retracts one belief, through the inner store, just before the first
/// batch write it is asked for: between the rebuild's candidate read and its write.
struct RetractBeforeFirstWrite {
    inner: Arc<RouterGraphStore>,
    pending: Mutex<Option<MemId>>,
}

#[async_trait]
impl GraphReader for RetractBeforeFirstWrite {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphStore for RetractBeforeFirstWrite {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        let pending = self.pending.lock().unwrap().take();
        if let Some(id) = pending {
            MemWriter::without_embedder(self.inner.clone())
                .retract(&ctx_at("agent-1", dt(JAN1)), id, None)
                .await
                .expect("the racing retract commits");
        }
        self.inner.write(ops).await
    }
}

#[tokio::test]
async fn rebuild_skips_a_belief_retracted_after_its_read() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    let kept = assert_at(&bare, "agent-1", JAN1, "kept").await;
    let raced = assert_at(&bare, "agent-1", JAN1, "raced").await;
    let store = Arc::new(RetractBeforeFirstWrite {
        inner: Arc::new(RouterGraphStore::new(fx.shared.clone())),
        pending: Mutex::new(Some(raced.clone())),
    });
    let w = MemWriter::new(store, Some(stub()));

    let done = w.rebuild_embeddings(false).await.unwrap();
    assert_eq!(done, rebuilt(2, 0, 0), "both were attempted");
    assert_eq!(super::support::belief_state(&fx, &raced).await, "retracted");
    assert_eq!(model_of(&fx, &raced).await, None);
    assert_eq!(model_of(&fx, &kept).await, Some(stub_model()));
    assert_eq!(
        w.embedding_status(&stub_model()).await.unwrap(),
        status(0, 0, 0)
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn rebuild_without_an_embedder_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    assert_at(&w, "agent-1", JAN1, "a fact").await;
    match w.rebuild_embeddings(false).await {
        Err(EpistemicError::InvalidInput(msg)) => {
            assert!(msg.contains("[semantic_index] enabled"), "{msg}")
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    assert!(embedded_ids(&fx).await.is_empty());
    fx.drop_db().await;
}

/// The stub embedder, failing on the documents `fails` accepts, counting its calls.
struct FailingEmbedder {
    inner: StubEmbedder,
    fails: fn(&str) -> bool,
    calls: AtomicUsize,
}

impl FailingEmbedder {
    fn new(fails: fn(&str) -> bool) -> Arc<Self> {
        Arc::new(Self {
            inner: StubEmbedder::new(DIM),
            fails,
            calls: AtomicUsize::new(0),
        })
    }
}

impl Embedder for FailingEmbedder {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.inner.embed_query(t)
    }
    fn embed_document(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if (self.fails)(t) {
            return Err(EpistemicError::Embedding("the model is unusable".into()));
        }
        self.inner.embed_document(t)
    }
}

/// An embedder that fails on the run's first embedding fails the rebuild with its
/// error before any write: an unusable model is one error, not a failure per belief.
#[tokio::test]
async fn an_unusable_model_fails_the_rebuild_before_any_write() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    for text in ["one", "two", "three"] {
        assert_at(&bare, "agent-1", JAN1, text).await;
    }
    let embedder = FailingEmbedder::new(|_| true);
    let w = fx.writer(Some(embedder.clone()));
    match w.rebuild_embeddings(false).await {
        Err(EpistemicError::Embedding(msg)) => assert!(msg.contains("unusable"), "{msg}"),
        other => panic!("expected the embedder's error, got {other:?}"),
    }
    assert_eq!(
        embedder.calls.load(Ordering::SeqCst),
        1,
        "only the probe ran"
    );
    assert!(embedded_ids(&fx).await.is_empty());
    fx.drop_db().await;
}

/// An embedder that panics on every document.
struct PanickingEmbedder(StubEmbedder);

impl Embedder for PanickingEmbedder {
    fn model_id(&self) -> &str {
        self.0.model_id()
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_query(t)
    }
    fn embed_document(&self, _: &str) -> Result<Vec<f32>, EpistemicError> {
        panic!("the model crashed")
    }
}

/// An embedder that panics on the run's first batch fails the rebuild before any
/// write, as an embedder error does.
#[tokio::test]
async fn a_panicking_model_fails_the_rebuild_before_any_write() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    for text in ["one", "two", "three"] {
        assert_at(&bare, "agent-1", JAN1, text).await;
    }
    let w = fx.writer(Some(Arc::new(PanickingEmbedder(StubEmbedder::new(DIM)))));
    match w.rebuild_embeddings(false).await {
        Err(EpistemicError::Embedding(msg)) => assert!(msg.contains("probe"), "{msg}"),
        other => panic!("expected the probe's error, got {other:?}"),
    }
    assert!(embedded_ids(&fx).await.is_empty());
    fx.drop_db().await;
}

/// Once the first embedding succeeds, a belief the embedder fails on is counted and
/// left as it was, and the rest are rebuilt.
#[tokio::test]
async fn a_belief_the_embedder_fails_on_after_the_probe_is_counted() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    let alpha = assert_at(&bare, "agent-1", JAN1, "alpha").await;
    let poison = assert_at(&bare, "agent-1", JAN1, "poison").await;
    let gamma = assert_at(&bare, "agent-1", JAN1, "gamma").await;
    let w = fx.writer(Some(FailingEmbedder::new(|t| t == "poison")));
    assert_eq!(w.rebuild_embeddings(false).await.unwrap(), rebuilt(2, 0, 1));
    assert_eq!(model_of(&fx, &alpha).await, Some(stub_model()));
    assert_eq!(model_of(&fx, &poison).await, None);
    assert_eq!(model_of(&fx, &gamma).await, Some(stub_model()));
    fx.drop_db().await;
}

/// A store whose second batch write fails.
struct FailSecondWrite {
    inner: RouterGraphStore,
    writes: AtomicUsize,
}

#[async_trait]
impl GraphReader for FailSecondWrite {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphStore for FailSecondWrite {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        if self.writes.fetch_add(1, Ordering::SeqCst) == 1 {
            return Err(EpistemicError::Storage("the write failed".into()));
        }
        self.inner.write(ops).await
    }
}

/// An error after a batch committed says what the committed batches did.
#[tokio::test]
async fn an_error_after_a_committed_batch_reports_it() {
    let fx = Fixture::new().await;
    let bare = fx.writer(None);
    for i in 0..70 {
        assert_at(&bare, "agent-1", JAN1, &format!("fact number {i}")).await;
    }
    let store = Arc::new(FailSecondWrite {
        inner: RouterGraphStore::new(fx.shared.clone()),
        writes: AtomicUsize::new(0),
    });
    let w = MemWriter::new(store, Some(stub()));
    match w.rebuild_embeddings(false).await {
        Err(EpistemicError::Storage(msg)) => {
            assert!(msg.starts_with("the write failed"), "{msg}");
            assert!(msg.contains("64 re-embedded and 0 pruned"), "{msg}");
            assert!(msg.contains("again is safe"), "{msg}");
        }
        other => panic!("expected a storage error, got {other:?}"),
    }
    assert_eq!(embedded_ids(&fx).await.len(), 64);
    fx.drop_db().await;
}
