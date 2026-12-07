//! The gate's exclusion of superseded and expired beliefs, and the visibility checks that refuse writes over another agent's private items.

use gecko_extension_api::{
    ActorId, DerivationMethod, Entrenchment, EpisodeDraft, EpistemicWriter, SupersedeMode,
    Visibility,
};

use super::support::{
    Fixture, belief, belief_ent, belief_state, belief_vis, ctx_at, dt, observe_as, rewrite_rows,
    storage_msg, supersessions_of,
};

// ─────────────────────────────────────────────────────────────────────────────
// gate excludes a superseded belief; is-superseded agrees; supersession lineage.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_and_is_superseded_exclude_superseded_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-02T00:00:00Z");

    let old = w
        .assert_belief(
            &ctx,
            belief("old view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let new = w
        .supersede(
            &ctx,
            old.clone(),
            belief("revised view", "agent-1", 0.9),
            "new evidence",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    assert!(w.is_superseded(&old).await.unwrap(), "old is superseded");
    assert!(!w.is_superseded(&new).await.unwrap(), "new is not");
    assert!(
        !w.gate(&old, &ActorId::new("agent-1"), now).await.unwrap(),
        "gate excludes superseded old"
    );
    assert!(
        w.gate(&new, &ActorId::new("agent-1"), now).await.unwrap(),
        "gate admits the new belief"
    );
    // scope: another actor does not own it → gate false.
    assert!(
        !w.gate(&new, &ActorId::new("other"), now).await.unwrap(),
        "gate enforces ownership scope"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// gate composes VISIBILITY, not owner-only scoping. A team/shared belief owned
// by a DIFFERENT agent is reachable; a private belief owned by another agent is not.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_composes_visibility_across_owners() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let now = dt("2026-01-02T00:00:00Z");
    // The graph owner is the ctx actor (see `insert_belief_ops`), so beliefs written
    // under `owner_ctx` are owned by "owner-agent".
    let owner_ctx = ctx_at("owner-agent", dt("2026-01-01T00:00:00Z"));
    let other = ActorId::new("other-agent");

    // TEAM-visibility belief owned by owner-agent ⇒ visible to a DIFFERENT agent.
    let team = w
        .assert_belief(
            &owner_ctx,
            belief_vis("team belief", "owner-agent", 0.7, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        w.gate(&team, &other, now).await.unwrap(),
        "a team-visibility belief passes gate for a non-owner (composes visibility)"
    );

    // SHARED-visibility belief owned by owner-agent ⇒ likewise visible.
    let shared = w
        .assert_belief(
            &owner_ctx,
            belief_vis("shared belief", "owner-agent", 0.7, Visibility::Shared),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        w.gate(&shared, &other, now).await.unwrap(),
        "a shared-visibility belief passes gate for a non-owner"
    );

    // PRIVATE belief owned by owner-agent ⇒ NOT visible to a different agent…
    let private = w
        .assert_belief(
            &owner_ctx,
            belief_vis("private belief", "owner-agent", 0.7, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    assert!(
        !w.gate(&private, &other, now).await.unwrap(),
        "a private belief owned by another agent is gated OUT"
    );
    // …but IS visible to its own owner.
    assert!(
        w.gate(&private, &ActorId::new("owner-agent"), now)
            .await
            .unwrap(),
        "a private belief passes gate for its owner"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// gate reads team visibility for an actor with no agent node, and writes none.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_passes_a_team_belief_for_a_fresh_actor() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let team = w
        .assert_belief(
            &ctx_at("owner-agent", dt("2026-01-01T00:00:00Z")),
            belief_vis("team belief", "owner-agent", 0.7, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let fresh = ActorId::new("agent-never-wrote");
    assert!(
        w.gate(&team, &fresh, dt("2026-01-02T00:00:00Z"))
            .await
            .unwrap(),
        "a team belief passes gate for a fresh actor"
    );
    let agents = fx
        .raw_fetch(
            r#"match $a isa agent, has agent-id "agent-never-wrote"; fetch { "a": $a.agent-id };"#,
        )
        .await;
    assert!(agents.is_empty(), "a read writes no agent: {agents:?}");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A superseded OR expired (interval ends before now) belief always fails gate,
// regardless of visibility/ownership.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_excludes_superseded_and_expired_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-03T00:00:00Z");
    let agent = ActorId::new("agent-1");

    // Superseded belief fails gate even for its owner.
    let old = w
        .assert_belief(
            &ctx,
            belief("old view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.supersede(
        &ctx,
        old.clone(),
        belief("new view", "agent-1", 0.9),
        "moved on",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    assert!(
        !w.gate(&old, &agent, now).await.unwrap(),
        "a superseded belief fails gate"
    );

    // Expired belief (its interval ends before now) fails gate.
    let expiring = w
        .assert_belief(
            &ctx,
            belief("time-boxed view", "agent-1", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    rewrite_rows(
        &fx,
        &expiring,
        "2026-01-01T00:00:01",
        &[("2026-01-01T00:00:00", Some("2026-01-02T00:00:00"))],
    )
    .await;
    assert!(
        !w.gate(&expiring, &agent, now).await.unwrap(),
        "an expired belief (its interval ends before now) fails gate"
    );

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A caller may only act on beliefs visible to it.
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn superseding_another_agents_private_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief("b's replacement", "agent-b", 0.6),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("another agent's private belief cannot be superseded"),
    );
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    assert_eq!(supersessions_of(&fx, &private).await, 0);
    let replacement = fx
        .raw_fetch(r#"match $b isa belief, has title "b's replacement"; fetch { "k": "x" };"#)
        .await;
    assert!(replacement.is_empty(), "no replacement was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_another_agents_private_user_stated_belief_reports_not_visible_not_entrenchment()
 {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's firmly held view", "agent-a", 0.9, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let err = w
        .supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief_ent("b's cheap guess", "agent-b", 0.3, Entrenchment::Llm),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect_err("another agent's private belief cannot be superseded");
    let msg = storage_msg(err);
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");

    fx.drop_db().await;
}

#[tokio::test]
async fn superseding_a_team_belief_of_another_agent_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    w.supersede(
        &ctx_at("agent-b", at),
        team.clone(),
        belief("b's revision", "agent-b", 0.6),
        "r",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect("a team belief is visible to another agent and may be superseded");
    assert_eq!(belief_state(&fx, &team).await, "superseded");
    assert_eq!(supersessions_of(&fx, &team).await, 1);

    fx.drop_db().await;
}

#[tokio::test]
async fn contesting_another_agents_private_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let a = ctx_at("agent-a", at);
    let b = ctx_at("agent-b", at);
    let private = w
        .assert_belief(
            &a,
            belief_vis("a's private claim", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let own = w
        .assert_belief(
            &b,
            belief("b's own claim", "agent-b", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.contest(&b, &[own.clone(), private.clone()])
            .await
            .expect_err("another agent's private belief cannot be contested"),
    );
    for want in [
        private.0.as_str(),
        "visible to the caller",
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
async fn deriving_from_another_agents_private_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private evidence", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's derived belief", "agent-b", 0.5),
            std::slice::from_ref(&private),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("another agent's private belief cannot be evidence"),
    );
    for want in [
        private.0.as_str(),
        "visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(r#"match $b isa belief, has title "b's derived belief"; fetch { "k": "x" };"#)
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn deriving_from_another_agents_episode_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let episode = w
        .observe(
            &ctx_at("agent-a", at),
            EpisodeDraft {
                text: "a's observation".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's belief from a's episode", "agent-b", 0.5),
            std::slice::from_ref(&episode),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("another agent's episode cannot be evidence"),
    );
    for want in [
        episode.0.as_str(),
        "visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let stored = fx
        .raw_fetch(
            r#"match $b isa belief, has title "b's belief from a's episode"; fetch { "k": "x" };"#,
        )
        .await;
    assert!(stored.is_empty(), "no belief was committed");

    fx.drop_db().await;
}

#[tokio::test]
async fn deriving_from_a_team_belief_and_an_own_episode_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let at = dt("2026-01-01T00:00:00Z");
    let b = ctx_at("agent-b", at);
    let episode = w
        .observe(
            &b,
            EpisodeDraft {
                text: "b's observation".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team evidence", "agent-a", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    w.assert_belief(
        &b,
        belief("b's synthesis", "agent-b", 0.5),
        &[team, episode],
        DerivationMethod::LlmSynthesis,
    )
    .await
    .expect("a team belief and the caller's own episode are visible evidence");

    fx.drop_db().await;
}
