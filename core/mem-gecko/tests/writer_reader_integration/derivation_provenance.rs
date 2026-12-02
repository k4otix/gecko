//! Run-stamped provenance, derivation chains that bypass the retrieval ledger, and transitive blast radius.

use std::collections::BTreeSet;

use gecko_extension_api::{
    DerivationMethod, EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter, MemId,
};

use super::support::{Fixture, belief, belief_ids, ctx_at, dt};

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

/// A derivation naming one evidence id twice is refused and writes nothing.
#[tokio::test]
async fn derive_refuses_duplicate_evidence() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let ep = w
        .observe(
            &ctx_at("agent-1", at),
            EpisodeDraft {
                text: "seen".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();

    let err = w
        .assert_belief(
            &ctx_at("agent-1", at),
            belief("twice", "agent-1", 0.5),
            &[ep.clone(), ep.clone()],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("duplicate evidence is refused");
    match err {
        EpistemicError::InvalidInput(m) => {
            assert!(m.contains(&ep.0) && m.contains("more than once"), "{m}")
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    assert!(
        belief_ids(&fx, r#"match $b isa belief, has title "twice";"#)
            .await
            .is_empty()
    );
    fx.drop_db().await;
}
