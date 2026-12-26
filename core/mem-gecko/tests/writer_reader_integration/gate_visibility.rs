//! The gate's exclusion of superseded and expired beliefs, and the visibility checks that refuse writes over another agent's private items.

use gecko_extension_api::{
    ActorId, DerivationMethod, Entrenchment, EpisodeDraft, EpistemicError, EpistemicReader,
    EpistemicWriter, MemId, SupersedeMode, Visibility, WritePolicy,
};

use super::reads_timeline::{first_page, timeline_as};
use super::support::{
    Fixture, assert_at, belief, belief_count, belief_ent, belief_state, belief_unscoped,
    belief_vis, ctx_at, dt, observe_as, refusal_msg, rewrite_rows, storage_msg, supersessions_of,
    visibility_of,
};

// ─────────────────────────────────────────────────────────────────────────────
// gate excludes a superseded belief; is-superseded agrees; supersession lineage.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn gate_and_is_superseded_exclude_superseded_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-02T00:00:00Z");

    let old = w
        .assert_belief(
            &ctx,
            belief("old view", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let new = w
        .supersede(
            &ctx,
            old.clone(),
            belief("revised view", 0.9),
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
    let w = fx.writer(None);
    let now = dt("2026-01-02T00:00:00Z");
    // The graph owner is the ctx actor (see `insert_belief_ops`), so beliefs written
    // under `owner_ctx` are owned by "owner-agent".
    let owner_ctx = ctx_at("owner-agent", dt("2026-01-01T00:00:00Z"));
    let other = ActorId::new("other-agent");

    // TEAM-visibility belief owned by owner-agent ⇒ visible to a DIFFERENT agent.
    let team = w
        .assert_belief(
            &owner_ctx,
            belief_vis("team belief", 0.7, Visibility::Team),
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
            belief_vis("shared belief", 0.7, Visibility::Shared),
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
            belief_vis("private belief", 0.7, Visibility::Private),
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
    let w = fx.writer(None);
    let team = w
        .assert_belief(
            &ctx_at("owner-agent", dt("2026-01-01T00:00:00Z")),
            belief_vis("team belief", 0.7, Visibility::Team),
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
    let w = fx.writer(None);
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let now = dt("2026-01-03T00:00:00Z");
    let agent = ActorId::new("agent-1");

    // Superseded belief fails gate even for its owner.
    let old = w
        .assert_belief(
            &ctx,
            belief("old view", 0.6),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.supersede(
        &ctx,
        old.clone(),
        belief("new view", 0.9),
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
            belief("time-boxed view", 0.6),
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
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = storage_msg(
        w.supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief("b's replacement", 0.6),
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
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's firmly held view", 0.9, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let err = w
        .supersede(
            &ctx_at("agent-b", at),
            private.clone(),
            belief_ent("b's cheap guess", 0.3, Entrenchment::Llm),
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
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let successor = w
        .supersede(
            &ctx_at("agent-b", at),
            team.clone(),
            belief("b's revision", 0.6),
            "r",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("a team belief is visible to another agent and may be superseded");
    assert_eq!(visibility_of(&fx, &successor).await, "team");
    assert_eq!(belief_state(&fx, &team).await, "superseded");
    assert_eq!(supersessions_of(&fx, &team).await, 1);

    fx.drop_db().await;
}

#[tokio::test]
async fn contesting_another_agents_private_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let a = ctx_at("agent-a", at);
    let b = ctx_at("agent-b", at);
    let private = w
        .assert_belief(
            &a,
            belief_vis("a's private claim", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let own = w
        .assert_belief(
            &b,
            belief("b's own claim", 0.5),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = refusal_msg(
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
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private evidence", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let msg = refusal_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's derived belief", 0.5),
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
    let w = fx.writer(None);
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

    let msg = refusal_msg(
        w.assert_belief(
            &ctx_at("agent-b", at),
            belief("b's belief from a's episode", 0.5),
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
    let w = fx.writer(None);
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
            belief_vis("a's team evidence", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    w.assert_belief(
        &b,
        belief("b's synthesis", 0.5),
        &[team, episode],
        DerivationMethod::LlmSynthesis,
    )
    .await
    .expect("a team belief and the caller's own episode are visible evidence");

    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// supersede keeps the replaced belief's visibility and never narrows it.
// ─────────────────────────────────────────────────────────────────────────────

/// Asserts a belief owned by `owner` with visibility `vis`.
async fn assert_vis(w: &mem_gecko::MemWriter, owner: &str, vis: Visibility) -> MemId {
    w.assert_belief(
        &ctx_at(owner, dt("2026-01-01T00:00:00Z")),
        belief_vis(&format!("{owner}'s belief"), 0.5, vis),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

/// Supersedes `old` as `actor` with the draft's visibility `vis`.
async fn supersede_vis(
    w: &mem_gecko::MemWriter,
    actor: &str,
    old: &MemId,
    vis: Option<Visibility>,
    mode: SupersedeMode,
) -> Result<MemId, EpistemicError> {
    let draft = gecko_extension_api::BeliefDraft {
        visibility: vis,
        ..belief_unscoped("the revision", 0.6)
    };
    w.supersede(
        &ctx_at(actor, dt("2026-02-01T00:00:00Z")),
        old.clone(),
        draft,
        "revised",
        mode,
    )
    .await
    .map(|s| s.id)
}

#[tokio::test]
async fn supersede_of_a_team_belief_without_visibility_inherits_team() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Team).await;

    let new = supersede_vis(&w, "agent-b", &old, None, SupersedeMode::WorldChange)
        .await
        .expect("a team belief may be superseded");

    assert_eq!(visibility_of(&fx, &new).await, "team");
    let a_sees = w
        .believed_at(
            &ctx_at("agent-a", dt("2026-03-01T00:00:00Z")),
            dt("2026-03-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(
        a_sees.contains(&new),
        "the owner of the old belief sees its successor"
    );
    let timeline = timeline_as(&fx, "agent-a", &first_page(25)).await;
    assert_eq!(timeline.events.len(), 1, "{:?}", timeline.events);
    fx.drop_db().await;
}

#[tokio::test]
async fn supersede_of_a_shared_belief_without_visibility_inherits_shared() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Shared).await;

    let new = supersede_vis(&w, "agent-b", &old, None, SupersedeMode::Correction)
        .await
        .expect("a shared belief may be superseded");

    assert_eq!(visibility_of(&fx, &new).await, "shared");
    fx.drop_db().await;
}

/// Regression test: a private belief's successor stays private.
#[tokio::test]
async fn supersede_of_a_private_belief_without_visibility_stays_private() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Private).await;

    let new = supersede_vis(&w, "agent-a", &old, None, SupersedeMode::WorldChange)
        .await
        .unwrap();

    assert_eq!(visibility_of(&fx, &new).await, "private");
    fx.drop_db().await;
}

#[tokio::test]
async fn narrowing_a_team_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Team).await;
    let before = belief_count(&fx).await;

    for actor in ["agent-a", "agent-b"] {
        let err = supersede_vis(
            &w,
            actor,
            &old,
            Some(Visibility::Private),
            SupersedeMode::WorldChange,
        )
        .await
        .expect_err("narrowing is refused");
        let EpistemicError::InvalidInput(msg) = err else {
            panic!("{actor}: expected InvalidInput, got {err:?}");
        };
        assert!(msg.contains("retract"), "{msg}");
    }

    assert_eq!(belief_state(&fx, &old).await, "asserted");
    assert_eq!(supersessions_of(&fx, &old).await, 0);
    assert_eq!(belief_count(&fx).await, before, "no successor was written");
    fx.drop_db().await;
}

#[tokio::test]
async fn narrowing_a_shared_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Shared).await;

    let err = supersede_vis(
        &w,
        "agent-a",
        &old,
        Some(Visibility::Private),
        SupersedeMode::Correction,
    )
    .await
    .expect_err("narrowing is refused");
    assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
    fx.drop_db().await;
}

#[tokio::test]
async fn narrowing_a_superseded_team_belief_is_refused_as_narrowing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_vis(&w, "agent-a", Visibility::Team).await;
    supersede_vis(&w, "agent-a", &old, None, SupersedeMode::Correction)
        .await
        .unwrap();

    let err = supersede_vis(
        &w,
        "agent-b",
        &old,
        Some(Visibility::Private),
        SupersedeMode::Correction,
    )
    .await
    .expect_err("refused");
    assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
    fx.drop_db().await;
}

/// Regression test: invariant 7 is checked before narrowing.
#[tokio::test]
async fn an_agent_barred_by_invariant_7_gets_entrenchment_not_narrowing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = w
        .assert_belief(
            &ctx_at("human", dt("2026-01-01T00:00:00Z")),
            gecko_extension_api::BeliefDraft {
                visibility: Some(Visibility::Team),
                ..belief_ent("a human's team belief", 0.9, Entrenchment::UserStated)
            },
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let agent = fx.writer(None).with_write_policy(WritePolicy::Agent);

    let err = supersede_vis(
        &agent,
        "agent-b",
        &old,
        Some(Visibility::Private),
        SupersedeMode::WorldChange,
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(err, EpistemicError::EntrenchmentViolation(_)),
        "{err:?}"
    );
    fx.drop_db().await;
}

/// Regression test: widening, and moving between team and shared, are allowed.
#[tokio::test]
async fn widening_and_team_shared_moves_are_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    for (from, to, want) in [
        (Visibility::Private, Visibility::Team, "team"),
        (Visibility::Team, Visibility::Shared, "shared"),
        (Visibility::Shared, Visibility::Team, "team"),
    ] {
        let old = assert_vis(&w, "agent-a", from).await;
        let new = supersede_vis(&w, "agent-a", &old, Some(to), SupersedeMode::Correction)
            .await
            .unwrap_or_else(|e| panic!("{from:?} -> {to:?}: {e:?}"));
        assert_eq!(visibility_of(&fx, &new).await, want, "{from:?} -> {to:?}");
    }
    fx.drop_db().await;
}

/// Regression test: an ownership with no visibility counts as private.
#[tokio::test]
async fn a_belief_with_no_stored_visibility_supersedes_to_private() {
    let fx = Fixture::new().await;
    observe_as(&fx.writer(None), "agent-a", dt("2026-01-01T00:00:00Z")).await;
    fx.raw_seed(
        r#"match $ag isa agent, has agent-id "agent-a";
           insert $b isa belief, has concept-id "mem/bel/novis", has title "unscoped",
               has belief-state "asserted", has entrenchment "inferred";
             ownership (owned: $b, owner: $ag);"#,
    )
    .await;
    assert_eq!(visibility_of(&fx, &MemId::new("mem/bel/novis")).await, "");
    let w = fx.writer(None);

    let new = supersede_vis(
        &w,
        "agent-a",
        &MemId::new("mem/bel/novis"),
        None,
        SupersedeMode::Correction,
    )
    .await
    .unwrap();

    assert_eq!(visibility_of(&fx, &new).await, "private");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_team_belief_with_no_stored_tier_inherits_team() {
    let fx = Fixture::new().await;
    observe_as(&fx.writer(None), "agent-a", dt("2026-01-01T00:00:00Z")).await;
    fx.raw_seed(
        r#"match $ag isa agent, has agent-id "agent-a";
           insert $b isa belief, has concept-id "mem/bel/notier", has title "untiered",
               has belief-state "asserted";
             ownership (owned: $b, owner: $ag), has visibility "team";"#,
    )
    .await;
    let old = MemId::new("mem/bel/notier");

    // The agent half is a regression check: an unreadable tier is refused.
    let agent = fx.writer(None).with_write_policy(WritePolicy::Agent);
    let err = supersede_vis(&agent, "agent-b", &old, None, SupersedeMode::Correction)
        .await
        .expect_err("an agent cannot supersede a belief whose tier it cannot read");
    assert!(
        matches!(err, EpistemicError::EntrenchmentViolation(_)),
        "{err:?}"
    );

    let new = supersede_vis(
        &fx.writer(None),
        "agent-b",
        &old,
        None,
        SupersedeMode::Correction,
    )
    .await
    .unwrap();
    assert_eq!(visibility_of(&fx, &new).await, "team");
    fx.drop_db().await;
}

/// catches: naming every id sent, or losing the caller's order.
#[tokio::test]
async fn evidence_names_only_the_ids_at_fault_in_order() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = "2026-01-01T00:00:00Z";
    let hidden = assert_at(&w, "agent-a", at, "a's private evidence").await;
    let own = assert_at(&w, "agent-b", at, "b's evidence").await;
    let missing = MemId::new("mem/bel/NOPE");

    let err = w
        .assert_belief(
            &ctx_at("agent-b", dt(at)),
            belief("b's derived belief", 0.5),
            &[hidden.clone(), own.clone(), missing.clone()],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect_err("two of the three ids cannot be evidence");
    let EpistemicError::NotFound {
        field,
        resource,
        ids,
        ..
    } = err
    else {
        panic!("expected NotFound, got {err:?}");
    };
    assert_eq!((field, resource), ("evidence", "memory-item"));
    assert_eq!(ids.iter().collect::<Vec<_>>(), [&hidden, &missing]);
    let stored = fx
        .raw_fetch(r#"match $b isa belief, has title "b's derived belief"; fetch { "k": "x" };"#)
        .await;
    assert!(stored.is_empty(), "no belief was committed");
    fx.drop_db().await;
}

/// An episode is a memory item, so it can be evidence, but it is no belief.
///
/// catches: a lookup looser than the write it explains.
#[tokio::test]
async fn contesting_an_episode_names_it() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let own = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "b's claim").await;
    let episode = w
        .observe(
            &ctx_at("agent-b", at),
            EpisodeDraft {
                text: "b's observation".into(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .unwrap();
    let err = w
        .contest(&ctx_at("agent-b", at), &[own, episode.clone()])
        .await
        .expect_err("an episode is not a claim");
    let EpistemicError::NotFound {
        field,
        resource,
        ids,
        ..
    } = err
    else {
        panic!("expected NotFound, got {err:?}");
    };
    assert_eq!((field, resource), ("claims", "belief"));
    assert_eq!(ids.iter().collect::<Vec<_>>(), [&episode]);
    fx.drop_db().await;
}
