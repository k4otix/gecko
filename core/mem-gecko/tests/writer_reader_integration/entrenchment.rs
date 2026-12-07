//! The tier an assertion is stored at (live TypeDB).

use gecko_extension_api::{ActorId, DerivationMethod, Entrenchment, EpistemicWriter};

use crate::support::{Fixture, belief_ent, ctx_at, dt};

async fn stored_tier(requested: Entrenchment) -> Option<Entrenchment> {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let id = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief_ent("a claim", "agent-1", 0.8, requested),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let tier = w
        .entrenchment_of(&id, &ActorId::new("agent-1"))
        .await
        .unwrap();
    fx.drop_db().await;
    tier
}

/// A human assertion may request a tier below its method's tier, and it is stored.
#[tokio::test]
async fn assert_writes_the_requested_lower_tier() {
    assert_eq!(
        stored_tier(Entrenchment::Inferred).await,
        Some(Entrenchment::Inferred)
    );
}

/// A human assertion may claim an axiom under the unrestricted policy.
#[tokio::test]
async fn human_assertion_may_assert_an_axiom() {
    assert_eq!(
        stored_tier(Entrenchment::Axiom).await,
        Some(Entrenchment::Axiom)
    );
}
