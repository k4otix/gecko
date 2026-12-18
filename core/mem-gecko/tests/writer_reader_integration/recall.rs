//! Recall gating over vector-search candidates, as-of recall that runs no vector search, and the non-vector fallback.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use gecko_extension_api::{
    ContextBudget, DerivationMethod, Embedder, EpistemicError, EpistemicReader, EpistemicWriter,
    RecallQuery, SupersedeMode, Visibility,
};

use super::support::{
    Fixture, belief, belief_vis, ctx_at, dt, observe_as, recall_as_of, stub_embedder,
};

// ─────────────────────────────────────────────────────────────────────────────
// THE CRUX (invariant 8): both beliefs were embedded, but recall gates inside the
// vector search, so the superseded one is never returned.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_never_leaks_a_superseded_belief() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("agent-1", dt("2026-01-02T00:00:00Z"));

    let w = fx.writer(Some(stub_embedder()));
    let kept = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("still valid belief", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let to_supersede = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("obsolete belief", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    // Supersede it → it becomes gateable.
    let replacement = w
        .supersede(
            &ctx,
            to_supersede.clone(),
            belief("replacement", 0.9),
            "obsoleted",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let chunks = w
        .recall(
            &ctx,
            RecallQuery::now("obsolete belief"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .unwrap();

    let ids: Vec<String> = chunks.iter().map(|c| c.id.0.clone()).collect();
    assert!(ids.contains(&kept.0), "the still-valid belief is recalled");
    assert!(ids.contains(&replacement.0), "its successor is recalled");
    assert!(
        !ids.contains(&to_supersede.0),
        "the SUPERSEDED belief is gated out and never leaks (invariant 8)"
    );

    fx.drop_db().await;
}

/// The stub embedder, counting the queries it embeds.
struct CountingQueries {
    inner: Arc<dyn Embedder>,
    queries: AtomicUsize,
}
impl Embedder for CountingQueries {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }
    fn dim(&self) -> usize {
        self.inner.dim()
    }
    fn embed_query(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        self.inner.embed_query(t)
    }
    fn embed_document(&self, t: &str) -> Result<Vec<f32>, EpistemicError> {
        self.inner.embed_document(t)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// As-of-T recall routes through believed-at and never runs a vector search.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_as_of_t_runs_no_vector_search() {
    let fx = Fixture::new().await;
    let counting = Arc::new(CountingQueries {
        inner: stub_embedder(),
        queries: AtomicUsize::new(0),
    });
    let w = fx.writer(Some(counting.clone()));
    let b = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("historical belief", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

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

    assert_eq!(
        counting.queries.load(Ordering::SeqCst),
        0,
        "an as-of-T recall never embeds a query for a vector search"
    );
    assert!(
        chunks.iter().any(|c| c.id == b),
        "believed-at returns the historical belief"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// As-of recall applies the same visibility rule as present-state recall.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn as_of_recall_hides_another_agents_private_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", 0.8, Visibility::Private),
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
    let w = fx.writer(None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's team belief", 0.8, Visibility::Team),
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
    let w = fx.writer(None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-b", dt("2026-01-01T00:00:00Z")),
            belief_vis("b's private belief", 0.8, Visibility::Private),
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
    let w = fx.writer(None);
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
                belief_vis(&format!("team belief {i}"), 0.8, Visibility::Team),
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
                belief_vis(&format!("tied belief {i}"), 0.8, Visibility::Team),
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
// An actor that has never written has no agent node, and its as-of recall still
// returns another agent's shared belief.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn as_of_recall_for_a_fresh_actor_sees_shared_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let shared = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's shared belief", 0.8, Visibility::Shared),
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
    assert_eq!(got, vec![shared], "a fresh actor reads shared beliefs");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Present-state recall without an embedder reads team and shared beliefs for an actor
// with no agent node, and still hides private ones.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn present_recall_for_a_fresh_actor_sees_shared_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let mut visible = Vec::new();
    for vis in [Visibility::Team, Visibility::Shared] {
        visible.push(
            w.assert_belief(
                &ctx_at("agent-a", at),
                belief_vis("a's visible belief", 0.8, vis),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap(),
        );
    }
    w.assert_belief(
        &ctx_at("agent-a", at),
        belief_vis("a's private belief", 0.8, Visibility::Private),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();

    let mut got: Vec<_> = w
        .recall(
            &ctx_at("agent-never-wrote", dt("2026-01-02T00:00:00Z")),
            RecallQuery::now("x"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    got.sort();
    visible.sort();
    assert_eq!(got, visible, "team and shared, never private");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// No embedder configured → recall falls back to select-for-context cleanly.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn recall_falls_back_without_an_embedder() {
    let fx = Fixture::new().await;
    let now = dt("2026-01-02T00:00:00Z");
    let w = fx.writer(None); // no embedder
    let b = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("recent salient belief", 0.9),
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
    assert_eq!(
        chunks.iter().find(|c| c.id == b).unwrap().text,
        "recent salient belief",
        "fallback recall returns the belief's text"
    );

    fx.drop_db().await;
}
