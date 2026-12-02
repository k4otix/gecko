//! A `TransactionReader` answers every read from the one transaction it opened.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{DerivationMethod, EpistemicWriter, GraphReader};

use super::support::{Fixture, belief, ctx_at, dt};

const BELIEF_IDS: &str = "match $b isa belief; fetch { \"id\": $b.concept-id };";

async fn reader(fx: &Fixture) -> TransactionReader {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    TransactionReader::open(handle).await.unwrap()
}

#[tokio::test]
async fn a_transaction_reader_sees_one_snapshot() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    w.assert_belief(
        &ctx,
        belief("first", "agent-1", 0.5),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();

    let held = reader(&fx).await;
    assert_eq!(held.read(BELIEF_IDS, &[], &[]).await.unwrap().len(), 1);

    w.assert_belief(
        &ctx,
        belief("second", "agent-1", 0.5),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap();

    assert_eq!(
        held.read(BELIEF_IDS, &[], &[]).await.unwrap().len(),
        1,
        "the held reader still answers from its snapshot"
    );
    assert_eq!(
        reader(&fx)
            .await
            .read(BELIEF_IDS, &[], &[])
            .await
            .unwrap()
            .len(),
        2
    );

    drop(held);
    fx.drop_db().await;
}
