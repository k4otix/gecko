//! Supersede entrenchment guards, refusals over missing or already-replaced beliefs, missing-id link ops, predictions, and contest.

use gecko_extension_api::{
    ActorId, Carry, DerivationMethod, EndedBelief, EndedState, Entrenchment, EpisodeDraft,
    EpistemicError, EpistemicWriter, MemId, SupersedeMode, Visibility,
};

use mem_gecko::reads::{SupersedeEffect, TimelineEvent};

use super::reads_card::card_as;
use super::reads_list::assert_as;
use super::reads_timeline::{first_page, timeline_as};
use super::support::{
    Fixture, agents_named, belief, belief_ent, belief_vis, ctx_at, dt, refusal_msg, rewrite_rows,
    storage_msg, superseded_shared, supersessions_of,
};

// ─────────────────────────────────────────────────────────────────────────────
// invariant-7 entrenchment guard — a lower-entrenchment belief is
// STRUCTURALLY forbidden from superseding a higher-entrenchment one (write NOTHING).
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_rejects_lower_entrenchment_and_leaves_graph_unchanged() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // A user-stated belief (HumanAssertion ⇒ entrenchment "user-stated").
    let held = w
        .assert_belief(
            &ctx,
            belief("firmly held view", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // An llm-synthesis (lowest-entrenchment) supersede is rejected with a typed error.
    let err = w
        .supersede(
            &ctx,
            held.clone(),
            belief_ent("cheap guess", 0.3, Entrenchment::Llm),
            "llm wants to overwrite",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a lower-entrenchment belief cannot supersede a higher one");
    assert!(matches!(err, EpistemicError::EntrenchmentViolation(_)));

    // The graph is UNCHANGED: the protected belief is still asserted…
    assert!(
        !w.is_superseded(&held).await.unwrap(),
        "the protected belief is NOT superseded"
    );
    // …no supersession lineage was written…
    let supers = fx
        .raw_fetch(r#"match $s isa supersession; fetch { "ca": $s.created-at };"#)
        .await;
    assert!(supers.is_empty(), "no supersession relation was written");
    // …and no new belief was minted (only the original remains).
    let beliefs = fx
        .raw_fetch(r#"match $b isa belief, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert_eq!(beliefs.len(), 1, "no new belief was minted");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Superseding a belief that does not exist errors and commits nothing: no orphan
// replacement belief is left behind.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_of_a_missing_belief_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let err = w
        .supersede(
            &ctx,
            MemId::new("mem/bel/does-not-exist"),
            belief("orphan replacement", 0.5),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("superseding a missing belief must fail");
    let msg = refusal_msg(err);
    assert!(msg.contains("mem/bel/does-not-exist"), "{msg}");

    let orphans = fx
        .raw_fetch(
            r#"match $b isa belief, has title $t; $t == "orphan replacement"; fetch { "t": $t };"#,
        )
        .await;
    assert!(orphans.is_empty(), "no replacement belief was committed");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Only a currently asserted belief can be superseded: a second supersede of the
// same belief is refused and forks nothing.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn superseding_an_already_superseded_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let a = w
        .assert_belief(
            &ctx,
            belief("belief a", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.supersede(
        &ctx,
        a.clone(),
        belief("belief b", 0.6),
        "r",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect("the first supersede succeeds");

    let msg = refusal_msg(
        w.supersede(
            &ctx,
            a.clone(),
            belief("belief c", 0.7),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a superseded belief cannot be superseded again"),
    );
    for want in [
        a.0.as_str(),
        "it was superseded, and its latest visible successor is",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(supersessions_of(&fx, &a).await, 1, "no B/C fork exists");
    let c = fx
        .raw_fetch(r#"match $b isa belief, has title "belief c"; fetch { "k": "x" };"#)
        .await;
    assert!(c.is_empty(), "the refused replacement was not committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_a_retracted_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let a = w
        .assert_belief(
            &ctx,
            belief("retracted belief", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           update $b has belief-state "retracted";"#,
        a.0
    ))
    .await;

    let msg = refusal_msg(
        w.supersede(
            &ctx,
            a.clone(),
            belief("replacement", 0.6),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("a retracted belief cannot be superseded"),
    );
    assert!(msg.contains(&a.0), "{msg}");
    assert!(msg.contains("it was retracted"), "{msg}");
    assert!(msg.contains("nothing was committed"), "{msg}");
    let state = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s; fetch {{ "s": $s }};"#,
            a.0
        ))
        .await;
    assert_eq!(state.len(), 1);
    assert_eq!(state[0]["s"], "retracted", "A stays retracted");
    assert_eq!(supersessions_of(&fx, &a).await, 0);

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A write whose ids match nothing fails and commits nothing.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn derive_with_a_missing_evidence_id_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let ep = w
        .observe(
            &ctx,
            EpisodeDraft {
                text: "real evidence".into(),
                event_time: ctx.occurred_at,
                ingest_time: ctx.occurred_at,
            },
        )
        .await
        .expect("observe");

    let msg = refusal_msg(
        w.assert_belief(
            &ctx,
            belief("orphan derivation", 0.5),
            &[ep.clone(), MemId::new("mem/ep/does-not-exist")],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("a missing evidence id must fail the derive"),
    );
    for want in [
        "mem/ep/does-not-exist",
        "no memory item",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(
            r#"match $b isa belief, has title $t; $t == "orphan derivation"; fetch { "t": $t };"#,
        )
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn contest_with_a_missing_claim_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("a real claim", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");

    let msg = refusal_msg(
        w.contest(&ctx, &[b.clone(), MemId::new("mem/bel/does-not-exist")])
            .await
            .expect_err("a missing claim must fail the contest"),
    );
    for want in [
        "mem/bel/does-not-exist",
        "no belief",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let anomalies = fx
        .raw_fetch(r#"match $a isa anomaly, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert!(anomalies.is_empty(), "no anomaly was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn rests_on_with_a_missing_assumption_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("resting belief", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");

    let msg = refusal_msg(
        w.rests_on(&ctx, b.clone(), &[MemId::new("mem/bel/does-not-exist")])
            .await
            .expect_err("a missing assumption must fail rests_on"),
    );
    for want in [
        "mem/bel/does-not-exist",
        "no memory item visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let edges = fx
        .raw_fetch(r#"match $r isa rests-on; $r links (resting: $x); $x has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert!(edges.is_empty(), "no rests-on was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn record_prediction_rejects_an_out_of_range_probability() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    for p in [1.5, -0.1, f64::NAN] {
        let err = w
            .record_prediction(&ctx, MemId::new("mem/bel/any"), p)
            .await
            .expect_err("an out-of-range probability must be refused");
        match err {
            EpistemicError::InvalidInput(m) => {
                assert!(
                    m.contains("probability") && m.contains(&p.to_string()),
                    "{m}"
                )
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert!(preds.is_empty(), "no prediction was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn record_prediction_on_a_missing_belief_errors_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let msg = storage_msg(
        w.record_prediction(&ctx, MemId::new("mem/bel/does-not-exist"), 0.3)
            .await
            .expect_err("a missing belief must fail record_prediction"),
    );
    for want in [
        "mem/bel/does-not-exist",
        "does not exist",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert!(preds.is_empty(), "no prediction was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn recording_a_second_open_prediction_is_refused_and_commits_nothing() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("it will rain", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();

    let msg = storage_msg(
        w.record_prediction(&ctx, b.clone(), 0.7)
            .await
            .expect_err("a second open prediction must be refused"),
    );
    for want in [
        b.0.as_str(),
        "already has an open prediction",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let preds = fx
        .raw_fetch(r#"match $p isa prediction-resolution, has predicted-probability $v; fetch { "v": $v };"#)
        .await;
    assert_eq!(preds.len(), 1, "exactly one prediction-resolution exists");
    w.resolve_prediction(&ctx, b, Outcome::Confirmed)
        .await
        .expect("the single open prediction still resolves");

    fx.drop_db().await;
}

#[tokio::test]
async fn recording_a_prediction_after_resolution_is_allowed() {
    use gecko_extension_api::Outcome;
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let b = w
        .assert_belief(
            &ctx,
            belief("it will hail", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.6).await.unwrap();
    w.resolve_prediction(&ctx, b.clone(), Outcome::Confirmed)
        .await
        .unwrap();
    w.record_prediction(&ctx, b.clone(), 0.8)
        .await
        .expect("a resolved prediction no longer blocks a new one");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// An equal-or-higher entrenchment supersede SUCCEEDS.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn supersede_allows_equal_or_higher_entrenchment() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // EQUAL: a user-stated belief superseded by another user-stated belief.
    let v1 = w
        .assert_belief(
            &ctx,
            belief("v1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let v2 = w
        .supersede(
            &ctx,
            v1.clone(),
            belief_ent("v2", 0.9, Entrenchment::UserStated),
            "revised by the same authority",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("equal-entrenchment supersede succeeds");
    assert!(w.is_superseded(&v1).await.unwrap(), "v1 is superseded");
    assert!(!w.is_superseded(&v2).await.unwrap(), "v2 is current");

    // HIGHER: an llm belief superseded by a more-entrenched inferred belief.
    let weak = w
        .assert_belief(
            &ctx,
            belief("weak llm claim", 0.4),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();
    let stronger = w
        .supersede(
            &ctx,
            weak.clone(),
            belief_ent("stronger inferred claim", 0.6, Entrenchment::Inferred),
            "upgraded",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("higher-entrenchment supersede succeeds");
    assert!(
        w.is_superseded(&weak).await.unwrap(),
        "the weak llm belief is superseded by a more-entrenched one"
    );
    assert!(!w.is_superseded(&stronger).await.unwrap());

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// contest builds a contradiction→anomaly hub; contradicts() reads it back.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn contest_and_contradicts() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    let b1 = w
        .assert_belief(
            &ctx,
            belief("X is true", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b2 = w
        .assert_belief(
            &ctx,
            belief("X is false", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b3 = w
        .assert_belief(
            &ctx,
            belief("unrelated", 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let anomaly = w.contest(&ctx, &[b1.clone(), b2.clone()]).await.unwrap();
    assert!(anomaly.0.starts_with("mem/anom/"));

    assert!(
        w.contradicts(&b1, &b2).await.unwrap(),
        "b1 and b2 share the contradiction hub"
    );
    assert!(!w.contradicts(&b1, &b3).await.unwrap(), "b1 and b3 do not");

    fx.drop_db().await;
}

/// A supersede whose new belief is `llm`, inherited or explicit, must carry
/// confidence below 1.0 (invariant 7), and writes nothing when it does not.
#[tokio::test]
async fn supersede_to_llm_refuses_confidence_one() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let old = w
        .assert_belief(
            &ctx,
            belief("guess", 0.5),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();

    for draft in [
        belief("certain", 1.0),
        belief_ent("certain", 1.0, Entrenchment::Llm),
    ] {
        let err = w
            .supersede(
                &ctx,
                old.clone(),
                draft,
                "sure now",
                SupersedeMode::Correction,
            )
            .await
            .expect_err("an llm belief at confidence 1.0 is refused");
        match err {
            EpistemicError::InvalidInput(m) => assert!(m.contains("invariant 7"), "{m}"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }
    assert_eq!(supersessions_of(&fx, &old).await, 0);
    fx.drop_db().await;
}

/// The invariant-7 guard holds for an actor whose first write is the supersede: a
/// shared user-stated belief is not replaced by its llm-tier draft.
#[tokio::test]
async fn the_supersede_guard_holds_for_a_fresh_actor() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let held = w
        .assert_belief(
            &ctx_at("agent-1", at),
            super::support::belief_vis(
                "a human said so",
                0.9,
                gecko_extension_api::Visibility::Shared,
            ),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let err = w
        .supersede(
            &ctx_at("agent-fresh", at),
            held.clone(),
            belief_ent("an agent disagrees", 0.5, Entrenchment::Llm),
            "disagree",
            SupersedeMode::Correction,
        )
        .await
        .expect_err("a weaker tier cannot replace a user-stated belief");
    assert!(
        matches!(err, EpistemicError::EntrenchmentViolation(_)),
        "{err:?}"
    );
    assert_eq!(supersessions_of(&fx, &held).await, 0);
    let agents = fx
        .raw_fetch(r#"match $a isa agent, has agent-id "agent-fresh"; fetch { "a": $a.agent-id };"#)
        .await;
    assert!(
        agents.is_empty(),
        "a refused supersede writes nothing: {agents:?}"
    );
    fx.drop_db().await;
}

/// A fresh actor's refused supersede of a superseded shared belief names the successor
/// it can see, and writes no `agent` node.
#[tokio::test]
async fn fresh_actor_supersede_of_a_superseded_shared_belief_names_its_successor() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let (old, successor) = superseded_shared(&w, "agent-a").await;
    let err = w
        .supersede(
            &ctx_at("agent-fresh", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            belief_vis("third view", 0.8, Visibility::Shared),
            "r",
            SupersedeMode::Correction,
        )
        .await
        .map(|s| s.id)
        .expect_err("a superseded belief cannot be superseded again");
    let EpistemicError::Refused {
        field: "old",
        ended: Some(ended),
        message: msg,
    } = err
    else {
        panic!("expected a refusal on `old`, got {err:?}");
    };
    assert_eq!(
        ended,
        EndedBelief {
            id: old.clone(),
            state: EndedState::Superseded {
                successor: Some(successor.clone())
            },
            edge: None,
        }
    );
    assert!(
        msg.contains(&format!("its latest visible successor is {}", successor.0)),
        "{msg}"
    );
    assert_eq!(supersessions_of(&fx, &old).await, 1);
    let agents = agents_named(&fx, "agent-fresh").await;
    assert!(
        agents.is_empty(),
        "a refused supersede writes nothing: {agents:?}"
    );
    fx.drop_db().await;
}

/// A belief both shared and owned by the reader yields one row per interval, not one
/// per visibility branch that holds.
#[tokio::test]
async fn current_rows_read_returns_one_row_per_interval() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let b = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("shared and mine", 0.8, Visibility::Shared),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let rows = w
        .current_rows_for_test(&b, &ActorId::new("agent-a"))
        .await
        .unwrap();
    assert_eq!(rows, vec![(dt("2026-01-01T00:00:00Z"), None)]);
    fx.drop_db().await;
}

/// The one supersede on the timeline as `actor`, and its effect.
async fn only_effect(fx: &Fixture, actor: &str) -> SupersedeEffect {
    let page = timeline_as(fx, actor, &first_page(25)).await;
    match page.events.as_slice() {
        [TimelineEvent::Supersede { effect, .. }] => effect.clone(),
        other => panic!("expected one supersede, got {other:?}"),
    }
}

/// A belief with two currently believed rows that both start before `eff` is
/// superseded by one world change at `eff`, which records `eff`.
#[tokio::test]
async fn world_change_over_two_open_rows_commits_once() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("two spells", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    rewrite_rows(
        &fx,
        &old,
        "2026-01-10T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            ("2026-02-10T00:00:00", None),
        ],
    )
    .await;
    let eff = dt("2026-03-01T00:00:00Z");
    let done = w
        .supersede(
            &ctx_at("agent-a", eff),
            old.clone(),
            belief_vis("changed", 0.8, Visibility::Team),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .expect("a world change over two open rows commits");
    assert_eq!(done.mode, SupersedeMode::WorldChange);
    assert_eq!(supersessions_of(&fx, &old).await, 1);
    assert_eq!(
        only_effect(&fx, "agent-a").await,
        SupersedeEffect::WorldChange { effective_at: eff }
    );
    fx.drop_db().await;
}

/// A world change at a time before every row of the belief is refused as a time the
/// belief does not hold at.
#[tokio::test]
async fn world_change_before_every_row_is_still_refused_by_window() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-02-01T00:00:00Z")),
            belief_vis("from february", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let msg = refusal_msg(
        w.supersede(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            old.clone(),
            belief_vis("earlier", 0.8, Visibility::Team),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("the belief does not hold on Jan 1"),
    );
    assert!(msg.contains("does not hold at the effective time"), "{msg}");
    assert_eq!(supersessions_of(&fx, &old).await, 0);
    fx.drop_db().await;
}

/// A world change at the start of the belief's only row keeps no row, so it closes
/// the row and is replied and recorded as a correction.
#[tokio::test]
async fn downgraded_world_change_is_stored_as_correction() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let old = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("from january", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let done = w
        .supersede(
            &ctx_at("agent-a", at),
            old.clone(),
            belief_vis("never so", 0.8, Visibility::Team),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .expect("a world change at the row's start commits");
    assert_eq!(done.mode, SupersedeMode::Correction);
    assert_eq!(
        only_effect(&fx, "agent-a").await,
        SupersedeEffect::Correction
    );
    assert!(
        w.current_rows_for_test(&old, &ActorId::new("agent-a"))
            .await
            .unwrap()
            .is_empty(),
        "the correction closes every row"
    );
    fx.drop_db().await;
}

/// catches: a plain supersede that drops what `carry` names, or marks every correction.
#[tokio::test]
async fn a_same_claim_supersede_marks_the_lineage_and_carries_the_assumptions() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let assumption = assert_as(&w, "a", "an assumption", Visibility::Team).await;
    let promoted = Carry {
        assumptions: true,
        same_claim: true,
    };
    for (carry, rests_on, marks) in [
        (promoted, vec![assumption.0.clone()], vec![true]),
        (Carry::default(), vec![], vec![]),
    ] {
        let old = assert_as(&w, "a", "a claim", Visibility::Team).await;
        w.rests_on(&ctx, old.clone(), std::slice::from_ref(&assumption))
            .await
            .unwrap();
        let new = w
            .supersede_with(
                &ctx,
                old,
                belief_vis("a claim, restated", 0.5, Visibility::Team),
                "restated",
                SupersedeMode::Correction,
                None,
                carry,
            )
            .await
            .unwrap()
            .id;

        let card = card_as(&fx, "a", &new.0).await.unwrap();
        assert_eq!(card.rests_on, rests_on, "{carry:?}");
        let marked: Vec<bool> = fx
            .raw_fetch(&format!(
                r#"match $n isa belief, has concept-id "{}";
                     $s isa supersession, links (superseding: $n), has same-claim $m;
                   fetch {{ "m": $m }};"#,
                new.0
            ))
            .await
            .iter()
            .map(|row| row["m"].as_bool().unwrap())
            .collect();
        assert_eq!(marked, marks, "{carry:?}");
    }
    fx.drop_db().await;
}
