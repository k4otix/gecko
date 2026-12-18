//! Run-stamped provenance, derivation chains that bypass the retrieval ledger, the retrieval axis a recall then a derive record, and transitive blast radius.

use std::collections::BTreeSet;
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::{
    ContextBudget, DerivationMethod, EpisodeDraft, EpistemicError, EpistemicReader,
    EpistemicWriter, MemId, RecallQuery,
};
use mem_gecko::MemWriter;

use super::support::{Fixture, belief, belief_ids, ctx_at, dt, stub_embedder};

// ─────────────────────────────────────────────────────────────────────────────
// Writer level: provenance is host-mediated + run-stamped.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn provenance_stamp_roundtrips_run_id_and_source() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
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
            belief("the host is compromised", 0.8),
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
    let w = fx.writer(None);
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
            belief("synthesized claim", 0.6),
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
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("assumption", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("resting belief", 0.7),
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
            belief("downstream belief", 0.5),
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
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let leaf = w
        .assert_belief(
            &ctx,
            belief("nothing depends on this", 0.9),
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
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("cycle a", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("cycle b", 0.9),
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
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let a = w
        .assert_belief(
            &ctx,
            belief("chain root", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("chain middle", 0.8),
            std::slice::from_ref(&a),
            DerivationMethod::TypeJoin,
        )
        .await
        .unwrap();
    let c = w
        .assert_belief(
            &ctx,
            belief("chain tip", 0.7),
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
    let w = fx.writer(None);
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
            belief("twice", 0.5),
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

// ─────────────────────────────────────────────────────────────────────────────
// The retrieval axis: a recall then a derive in one run auto-links; with
// provenance off, nothing is minted.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn retrieval_provenance_links_synthesized_belief() {
    let fx = Fixture::new().await;
    let w = fx
        .writer(Some(stub_embedder()))
        .with_retrieval_provenance(true);
    let ctx = ctx_at("agent-1", dt("2026-01-02T00:00:00Z"));

    // A prior belief that the semantic recall will surface as a gated candidate.
    let evidence = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("smb lateral movement observed", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // Recall surfaces it, stamping a retrieval-event and a scratch entry.
    let chunks = w
        .recall(
            &ctx,
            RecallQuery::now("lateral movement"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .unwrap();
    assert!(
        chunks.iter().any(|c| c.id == evidence),
        "recall surfaced the prior belief"
    );
    let events = fx
        .raw_fetch(r#"match $re isa retrieval-event, has retrieval-method $m; fetch { "m": $m };"#)
        .await;
    assert_eq!(events.len(), 1, "exactly one semantic retrieval-event");
    assert_eq!(events[0]["m"], "semantic");

    // A belief synthesized from the recalled evidence.
    let synth = w
        .assert_belief(
            &ctx,
            belief("host is compromised via smb", 0.7),
            std::slice::from_ref(&evidence),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();
    let prov = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has retrieval-provenance $p; fetch {{ "p": $p }};"#,
            synth.0
        ))
        .await;
    assert_eq!(
        prov.len(),
        1,
        "the synthesized belief has the retrieval axis"
    );
    assert_eq!(prov[0]["p"], "semantic");

    // An informs-synthesis edge back to the retrieval-event, its surfaced edge used.
    let link = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $re isa retrieval-event;
                 informs-synthesis (retrieval: $re, synthesized: $b);
                 surfaced (surfacer: $re, item: $ev), has was-used $u;
                 $ev has concept-id "{}";
               fetch {{ "u": $u }};"#,
            synth.0, evidence.0
        ))
        .await;
    assert_eq!(link.len(), 1, "informs-synthesis ties belief and retrieval");
    assert_eq!(link[0]["u"], true, "the used surfaced edge is was-used");

    // The retrieval ledger is walked by its own function, never derivation-chain.
    let chain = w.derivation_chain(synth.clone()).await.unwrap();
    assert!(
        chain.contains(&evidence),
        "derivation-chain walks the evidence"
    );
    assert_eq!(w.retrieval_provenance_of(&synth).await.unwrap().len(), 1);
    fx.drop_db().await;
}

#[tokio::test]
async fn plain_sync_produces_zero_retrieval_events() {
    let fx = Fixture::new().await;
    // No embedder, and retrieval provenance off.
    let w = MemWriter::without_embedder(Arc::new(RouterGraphStore::new(fx.shared.clone())));
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    w.observe(
        &ctx,
        EpisodeDraft {
            text: "ingested a record".into(),
            event_time: dt("2026-01-01T00:00:00Z"),
            ingest_time: dt("2026-01-01T00:00:00Z"),
        },
    )
    .await
    .unwrap();
    let b = w
        .assert_belief(
            &ctx,
            belief("a synced belief", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let events = fx
        .raw_fetch(r#"match $re isa retrieval-event; fetch { "id": $re.concept-id };"#)
        .await;
    assert!(events.is_empty(), "a plain sync mints no retrieval-event");
    let flags = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has retrieval-provenance $p; fetch {{ "p": $p }};"#,
            b.0
        ))
        .await;
    assert!(
        flags.is_empty(),
        "the belief carries no retrieval-provenance"
    );
    fx.drop_db().await;
}
