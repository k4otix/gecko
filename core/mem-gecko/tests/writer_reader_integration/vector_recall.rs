//! Present-state recall from TypeDB's native vector search: both modes return the
//! winning rung's gated, model-matched pool ordered by similarity plus a small boost
//! for confidence and recency, which a brute-force cosine over the stored vectors
//! confirms.

use std::sync::Arc;

use gecko_extension_api::{
    BeliefDraft, Chunk, ContextBudget, DerivationMethod, Embedder, EpistemicError, EpistemicReader,
    EpistemicWriter, MemId, RecallQuery, RunContext, Visibility,
};
use gecko_semantic_index::StubEmbedder;
use mem_gecko::{MemWriter, RecallMode, STUB_FLOOR, VectorRecall};

use super::support::{Fixture, belief, belief_vis, ctx_at, dt};

/// The width of a stored belief embedding.
const DIM: usize = 1024;

/// When every belief is written.
const WRITTEN: &str = "2026-01-01T00:00:00Z";
/// When every recall runs.
const RECALLED: &str = "2026-01-02T00:00:00Z";

/// Distinct beliefs of agent-1, each with its confidence (and so its boost). The most
/// similar to the brute-force query is among the least confident.
const TEXTS: [(&str, f64); 8] = [
    ("credential dumping from process memory", 0.9),
    ("lateral movement over remote services", 0.3),
    ("scheduled task persistence", 0.5),
    ("phishing with malicious attachments", 0.7),
    ("data exfiltration over DNS", 0.4),
    ("ransomware encrypting file shares", 0.8),
    ("kerberoasting service tickets", 0.6),
    ("living off the land binaries", 0.2),
];

/// A 1024-wide embedder that embeds as the stub does under another model id.
struct OtherModel(StubEmbedder);

impl Embedder for OtherModel {
    fn model_id(&self) -> &str {
        "other@1"
    }
    fn dim(&self) -> usize {
        DIM
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_query(t)
    }
    fn embed_document(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_document(t)
    }
}

fn stub() -> Arc<StubEmbedder> {
    Arc::new(StubEmbedder::new(DIM))
}

/// A writer with the stub embedder, recalling as `recall` says.
fn native_writer(fx: &Fixture, recall: VectorRecall) -> MemWriter {
    fx.writer(Some(stub())).with_vector_recall(recall)
}

/// Asserts `draft` for `actor` at [`WRITTEN`] and returns its id.
async fn write(w: &MemWriter, actor: &str, draft: BeliefDraft) -> MemId {
    w.assert_belief(
        &ctx_at(actor, dt(WRITTEN)),
        draft,
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

/// A present-state recall of `text` by `ctx` for `k` chunks.
async fn recall_in(w: &MemWriter, ctx: &RunContext, text: &str, k: usize) -> Vec<Chunk> {
    w.recall(ctx, RecallQuery::now(text), ContextBudget { max_chunks: k })
        .await
        .expect("recall")
}

/// A present-state recall of `text` by agent-1 at [`RECALLED`] for `k` chunks.
async fn recall(w: &MemWriter, text: &str, k: usize) -> Vec<Chunk> {
    recall_in(w, &ctx_at("agent-1", dt(RECALLED)), text, k).await
}

fn ids(chunks: &[Chunk]) -> Vec<String> {
    chunks.iter().map(|c| c.id.0.clone()).collect()
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let n = |v: &[f32]| v.iter().map(|x| x * x).sum::<f32>().sqrt();
    dot / (n(a) * n(b))
}

/// The stub similarity of query `q` to document `d`.
fn sim(q: &str, d: &str) -> f32 {
    let e = StubEmbedder::new(DIM);
    cosine(&e.embed_query(q).unwrap(), &e.embed_document(d).unwrap())
}

/// The ladder's rungs over `floor`: 0.80 down in steps of 0.05 while above `floor`,
/// then `floor`.
fn rungs(floor: f64) -> Vec<f64> {
    let mut out: Vec<f64> = (0..)
        .map(|i| f64::from(80 - 5 * i) / 100.0)
        .take_while(|t| *t > floor + 1e-9)
        .collect();
    out.push(floor);
    out
}

/// Seeds `TEXTS` for agent-1 plus one private belief of agent-2's holding the query
/// text (the nearest vector overall, which the gate hides from agent-1), recalls
/// `query` as agent-1 under `recall`, and compares with brute force over agent-1's
/// beliefs: the winning rung's pool (or the top k for topk), ordered by similarity plus
/// boost, then similarity, then id, truncated to `k`. Returns how many beliefs recall
/// returned.
async fn recall_matches_brute_force(recall_as: VectorRecall, k: usize) -> usize {
    let fx = Fixture::new().await;
    let w = native_writer(&fx, recall_as);
    // Shares words with most of `TEXTS`, so their similarities differ.
    let query = "credential dumping over remote services with malicious data on file shares";
    // (id, similarity, confidence)
    let mut own: Vec<(String, f32, f64)> = Vec::new();
    for (t, conf) in TEXTS {
        let id = write(&w, "agent-1", belief(t, conf)).await;
        own.push((id.0, sim(query, t), conf));
    }
    let hidden = write(&w, "agent-2", belief_vis(query, 0.9, Visibility::Private)).await;

    let got = recall(&w, query, k).await;

    let floor = recall_as.floor as f32;
    let mut above: Vec<(String, f32, f64)> = own.iter().filter(|o| o.1 >= floor).cloned().collect();
    let mut pool: Vec<(String, f32, f64)> = match recall_as.mode {
        RecallMode::Ladder => {
            let rung = rungs(recall_as.floor)
                .into_iter()
                .find(|t| above.iter().filter(|o| o.1 >= *t as f32).count() >= k)
                .unwrap_or(recall_as.floor);
            above.into_iter().filter(|o| o.1 >= rung as f32).collect()
        }
        RecallMode::TopK => {
            // The k most similar; among beliefs tied with the k-th, the server keeps
            // any of them, so the pool is the ones it returned.
            above.sort_by(|a, b| b.1.total_cmp(&a.1));
            let n = k.min(above.len());
            let edge = above.get(n.wrapping_sub(1)).map_or(f32::INFINITY, |o| o.1);
            let got_ids = ids(&got);
            assert_eq!(got_ids.len(), n, "{recall_as:?}");
            for o in &above {
                if o.1 > edge {
                    assert!(got_ids.contains(&o.0), "{} above the k-th is returned", o.0);
                }
            }
            above
                .into_iter()
                .filter(|o| o.1 >= edge && got_ids.contains(&o.0))
                .collect()
        }
    };
    // Every belief is a day old, so `act` is (1 + confidence) * 0.5^(1/7), and the boost
    // 0.05 * act / 2 is 0.022643 * (1 + confidence).
    let key = |o: &(String, f32, f64)| f64::from(o.1) + 0.022643 * (1.0 + o.2);
    pool.sort_by(|a, b| {
        key(b)
            .total_cmp(&key(a))
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    pool.truncate(k);
    let want: Vec<String> = pool.iter().map(|o| o.0.clone()).collect();
    assert_eq!(ids(&got), want, "{recall_as:?}");
    assert!(
        !ids(&got).contains(&hidden.0),
        "the gate hid agent-2's belief"
    );
    for (c, o) in got.iter().zip(&pool) {
        assert!((c.score - o.1).abs() < 1e-4, "{} vs {}", c.score, o.1);
    }
    fx.drop_db().await;
    got.len()
}

#[tokio::test]
async fn ladder_recall_is_the_gated_ranked_pool() {
    recall_matches_brute_force(
        VectorRecall::new(RecallMode::Ladder, STUB_FLOOR).unwrap(),
        3,
    )
    .await;
}

#[tokio::test]
async fn ladder_recall_with_a_floor_returns_fewer_than_k() {
    let n =
        recall_matches_brute_force(VectorRecall::new(RecallMode::Ladder, 0.05).unwrap(), 8).await;
    assert!(
        0 < n && n < 8,
        "the floor cut some but not all beliefs: {n}"
    );
}

#[tokio::test]
async fn topk_recall_is_the_gated_ranked_top_k() {
    recall_matches_brute_force(VectorRecall::new(RecallMode::TopK, STUB_FLOOR).unwrap(), 3).await;
}

#[tokio::test]
async fn topk_recall_with_a_floor_returns_fewer_than_k() {
    let n = recall_matches_brute_force(VectorRecall::new(RecallMode::TopK, 0.05).unwrap(), 8).await;
    assert!(
        0 < n && n < 8,
        "the floor cut some but not all beliefs: {n}"
    );
}

/// The stored `embedding-model` of belief `id`, or `None` when it has none.
async fn model_of(fx: &Fixture, id: &MemId) -> Option<String> {
    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
               fetch {{ "m": $b.embedding-model }};"#,
            id.0
        ))
        .await;
    rows[0]["m"].as_str().map(str::to_string)
}

#[tokio::test]
async fn a_belief_from_another_model_is_not_recalled() {
    let fx = Fixture::new().await;
    let query = "dumping credentials from lsass";
    let other = fx.writer(Some(Arc::new(OtherModel(StubEmbedder::new(DIM)))));
    let foreign = write(&other, "agent-1", belief(query, 0.9)).await;
    assert_eq!(
        model_of(&fx, &foreign).await.as_deref(),
        Some("other@1"),
        "the foreign belief carries its own model's embedding"
    );
    let w = native_writer(&fx, VectorRecall::default());
    let own = write(&w, "agent-1", belief("scheduled task persistence", 0.5)).await;

    for mode in [RecallMode::Ladder, RecallMode::TopK] {
        let w = native_writer(&fx, VectorRecall::new(mode, STUB_FLOOR).unwrap());
        let got = recall(&w, query, 10).await;
        assert_eq!(ids(&got), vec![own.0.clone()], "{mode:?}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn recall_orders_by_similarity_then_confidence_then_id() {
    let fx = Fixture::new().await;
    let w = native_writer(&fx, VectorRecall::default());
    let (near, far) = ("t one", "something else entirely");
    assert!(
        sim(near, near) > sim(near, far) + 0.05,
        "the near text is closer by more than the largest boost"
    );
    let far_sure = write(&w, "agent-1", belief(far, 0.95)).await;
    let near_unsure = write(&w, "agent-1", belief(near, 0.1)).await;
    let near_sure = write(&w, "agent-1", belief(near, 0.9)).await;
    let mut tied = [
        write(&w, "agent-1", belief(near, 0.5)).await,
        write(&w, "agent-1", belief(near, 0.5)).await,
    ];
    tied.sort_by(|a, b| a.0.cmp(&b.0));

    let got = recall(&w, near, 5).await;
    assert_eq!(
        ids(&got),
        [&near_sure, &tied[0], &tied[1], &near_unsure, &far_sure].map(|m| m.0.clone()),
        "similarity first, then confidence, then id"
    );
    fx.drop_db().await;
}

/// The beliefs surfaced by a `retrieval-event`, one entry per `surfaced` edge.
async fn surfaced_items(fx: &Fixture) -> Vec<String> {
    let mut items: Vec<String> = fx
        .raw_fetch(
            r#"match $re isa retrieval-event; surfaced (surfacer: $re, item: $b);
                 $b has concept-id $id;
               fetch { "id": $id };"#,
        )
        .await
        .iter()
        .map(|d| d["id"].as_str().unwrap().to_string())
        .collect();
    items.sort();
    items
}

#[tokio::test]
async fn recall_records_only_returned_chunks() {
    let fx = Fixture::new().await;
    let w = native_writer(&fx, VectorRecall::default()).with_retrieval_provenance(true);
    let text = "credential dumping from process memory";
    let all = [
        write(&w, "agent-1", belief(text, 0.2)).await,
        write(&w, "agent-1", belief(text, 0.9)).await,
        write(&w, "agent-1", belief(text, 0.5)).await,
    ];
    let ctx = ctx_at("agent-1", dt(RECALLED));
    let got = recall_in(&w, &ctx, text, 1).await;
    assert_eq!(ids(&got), vec![all[1].0.clone()]);
    assert_eq!(
        surfaced_items(&fx).await,
        vec![all[1].0.clone()],
        "only the returned chunk is surfaced"
    );
    let matched = ctx.matched_retrievals(&all);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].1, vec![all[1].clone()]);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_recall_below_the_floor_returns_nothing() {
    let fx = Fixture::new().await;
    let w = native_writer(&fx, VectorRecall::default());
    for (t, conf) in TEXTS {
        write(&w, "agent-1", belief(t, conf)).await;
    }
    let off_topic = "a recipe for sourdough bread";
    for mode in [RecallMode::Ladder, RecallMode::TopK] {
        let w = native_writer(&fx, VectorRecall::new(mode, 0.99).unwrap());
        assert!(
            recall(&w, off_topic, 5).await.is_empty(),
            "{mode:?}: nothing reaches the floor"
        );
    }
    // The same corpus at the stub floor does answer, so the floor is what emptied it.
    assert_eq!(recall(&w, off_topic, 5).await.len(), 5);
    fx.drop_db().await;
}
