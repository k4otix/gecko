//! The retrieval-score, select-for-context and canonical-entity functions, the prediction lifecycle, and retrieval links on derive.

use std::sync::Arc;

use gecko_extension_api::{
    ActorId, ConceptId, ContextBudget, DerivationMethod, EpistemicReader, EpistemicWriter, MemId,
    RecallQuery, RunContext,
};
use mem_gecko::MemWriter;

use super::provenance::SEED_AGENT;
use super::support::{Fixture, StubEmbedder, StubIndex, belief, ctx_at, dt, storage_msg};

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
async fn canonical_entity_keeps_a_resolution_until_its_world_change_takes_effect() {
    use gecko_extension_api::{EpistemicWriter, SupersedeMode};

    let fx = Fixture::new().await;
    // The writer's own clock is the system clock, which `canonical_entity` reads.
    let w = fx.writer(None, None);

    fx.raw_seed(
        r#"insert
             $ra isa concept, has concept-id "src-a/host";
             $rb isa concept, has concept-id "src-b/host";
             $res isa resolution, has concept-id "mem/bel/res", has belief-state "asserted";
             $ep isa episode, has concept-id "mem/ep/rs",
                 has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
             derivation (derived: $res, source: $ep), has derivation-method "type-join";
             resolves (resolution-belief: $res, record-a: $ra, record-b: $rb);"#,
    )
    .await;

    // The resolution is replaced by a world change that takes effect tomorrow.
    let tomorrow = chrono::Utc::now() + chrono::Duration::days(1);
    let mut replacement = belief("a replacement", SEED_AGENT, 0.5);
    replacement.valid_from = Some(tomorrow);
    w.supersede(
        &ctx_at(SEED_AGENT, chrono::Utc::now()),
        MemId::new("mem/bel/res"),
        replacement,
        "the hosts diverge tomorrow",
        SupersedeMode::WorldChange,
    )
    .await
    .unwrap();

    let mut canon = w
        .canonical_entity(&ConceptId::new("src-a/host"))
        .await
        .unwrap();
    canon.sort();
    assert_eq!(
        canon,
        vec![ConceptId::new("src-a/host"), ConceptId::new("src-b/host")],
        "the resolution still holds today"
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
