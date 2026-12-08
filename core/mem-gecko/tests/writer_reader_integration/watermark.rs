//! The index watermark: what moves it, what leaves it, and what tells a recreated
//! database apart from the one it replaced.

use std::sync::Arc;

use gecko_extension_api::{
    ConceptId, ContextBudget, DerivationMethod, EpistemicReader, EpistemicWriter, RecallQuery,
    SupersedeMode,
};
use mem_gecko::IndexWatermark;

use super::support::{Fixture, StubEmbedder, StubIndex, belief, ctx_at, dt, observe_as};

#[tokio::test]
async fn an_empty_database_has_a_zero_watermark() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    assert_eq!(
        w.index_watermark().await.unwrap(),
        IndexWatermark {
            validity_rows: 0,
            closed_validity_rows: 0,
            last_recorded_from: None,
            last_recorded_to: None,
        }
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn reading_twice_without_writes_is_stable() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    w.assert_belief(
        &ctx_at("u", dt("2026-01-01T00:00:00Z")),
        belief("a claim", 0.9),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();
    let a = w.index_watermark().await.unwrap();
    let b = w.index_watermark().await.unwrap();
    assert_eq!(a, b);
    assert_eq!(a.validity_rows, 1);
    assert!(a.last_recorded_from.is_some());
    fx.drop_db().await;
}

#[tokio::test]
async fn each_indexed_write_moves_the_watermark() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = |s: &str| ctx_at("u", dt(s));

    let w0 = w.index_watermark().await.unwrap();
    let first = w
        .assert_belief(
            &at("2026-01-01T00:00:00Z"),
            belief("first", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let w1 = w.index_watermark().await.unwrap();
    assert_ne!(w1, w0, "assert_belief moves it");

    let second = w
        .supersede(
            &at("2026-01-02T00:00:00Z"),
            first,
            belief("second", 0.9),
            "replaced",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let w2 = w.index_watermark().await.unwrap();
    assert_ne!(w2, w1, "supersede moves it");
    assert!(w2.closed_validity_rows > w1.closed_validity_rows);

    w.retract(&at("2026-01-03T00:00:00Z"), second, Some("wrong"))
        .await
        .unwrap();
    let w3 = w.index_watermark().await.unwrap();
    assert_ne!(w3, w2, "retract moves it");
    assert!(w3.closed_validity_rows > w2.closed_validity_rows);

    fx.drop_db().await;
}

/// Episodes are never indexed, so observing one leaves the watermark and triggers
/// no reconciliation.
#[tokio::test]
async fn an_observe_leaves_the_watermark() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let before = w.index_watermark().await.unwrap();
    observe_as(&w, "u", dt("2026-01-04T00:00:00Z")).await;
    assert_eq!(w.index_watermark().await.unwrap(), before);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_recorded_recall_leaves_the_watermark() {
    let fx = Fixture::new().await;
    let b = fx
        .writer(None, None)
        .assert_belief(
            &ctx_at("u", dt("2026-01-01T00:00:00Z")),
            belief("a recalled claim", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let w = fx
        .writer(
            Some(Arc::new(StubEmbedder)),
            Some(StubIndex::with(vec![(ConceptId(b.0.clone()), 0.9)])),
        )
        .with_retrieval_provenance(true);

    let before = w.index_watermark().await.unwrap();
    let chunks = w
        .recall(
            &ctx_at("u", dt("2026-01-02T00:00:00Z")),
            RecallQuery::now("claim"),
            ContextBudget { max_chunks: 5 },
        )
        .await
        .unwrap();
    assert_eq!(chunks.len(), 1);
    let events = fx
        .raw_fetch("match $r isa retrieval-event; fetch { \"id\": $r.concept-id };")
        .await;
    assert!(!events.is_empty(), "the recall recorded a retrieval-event");
    assert_eq!(w.index_watermark().await.unwrap(), before);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_recreated_database_with_equal_counts_differs() {
    let fx = Fixture::new().await;
    let write = |w: mem_gecko::MemWriter, at: &'static str| async move {
        w.assert_belief(
            &ctx_at("u", dt(at)),
            belief("only claim", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
        w.index_watermark().await.unwrap()
    };
    let a = write(fx.writer(None, None), "2026-01-01T00:00:00Z").await;
    fx.drop_db().await;

    let again = Fixture::named(fx.name.clone()).await;
    // The same run time both times: only the host's write stamp tells them apart.
    let b = write(again.writer(None, None), "2026-01-01T00:00:00Z").await;
    assert_eq!(
        (a.validity_rows, a.closed_validity_rows),
        (b.validity_rows, b.closed_validity_rows),
    );
    assert_ne!(a, b, "the stamps tell the recreated database apart");
    again.drop_db().await;
}

/// Regression test: a correction (`SupersedeMode::Correction`) inherits the old
/// belief's rows and closes them in system time, so it moves the watermark too.
#[tokio::test]
async fn a_correction_moves_the_watermark() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let wrong = w
        .assert_belief(
            &ctx_at("u", dt("2026-01-01T00:00:00Z")),
            belief("wrong", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let before = w.index_watermark().await.unwrap();
    w.supersede(
        &ctx_at("u", dt("2026-01-02T00:00:00Z")),
        wrong,
        belief("right", 0.9),
        "it was always right",
        SupersedeMode::Correction,
    )
    .await
    .unwrap();
    let after = w.index_watermark().await.unwrap();
    assert_ne!(after, before);
    assert!(after.closed_validity_rows > before.closed_validity_rows);
    assert!(after.validity_rows > before.validity_rows);
    fx.drop_db().await;
}
