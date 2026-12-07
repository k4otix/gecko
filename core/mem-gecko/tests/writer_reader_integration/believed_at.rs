//! Present-time `believed-at` reads and as-of reads across supersedes, world changes and visibility.

use gecko_extension_api::{
    DerivationMethod, EpistemicReader, EpistemicWriter, SupersedeMode, Visibility,
};

use super::support::{
    Fixture, assert_at, belief, belief_vis, ctx_at, dt, observe_as, recall_as_of, rewrite_rows,
    validity_rows,
};

// ─────────────────────────────────────────────────────────────────────────────
// believed-at is the temporal path (never the index).
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn believed_at_returns_the_as_of_set() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);

    let b1 = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("early belief", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let b2 = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            belief("later belief", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    let feb = w
        .believed_at(&ctx, dt("2026-02-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(
        feb.contains(&b1) && !feb.contains(&b2),
        "as-of Feb: only the early belief"
    );

    let apr = w
        .believed_at(&ctx, dt("2026-04-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(
        apr.contains(&b1) && apr.contains(&b2),
        "as-of Apr: both beliefs"
    );

    fx.drop_db().await;
}

/// A supersede closes the old belief's validity window, so as-of reads before it see
/// the old belief and as-of reads after it see only its successor.
#[tokio::test]
async fn believed_at_reads_across_a_supersede() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = w
        .assert_belief(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            belief("first view", "agent-1", 0.8),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let new = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            belief("revised view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    let feb = w
        .believed_at(&ctx, dt("2026-02-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        feb,
        vec![old.clone()],
        "before the supersede: only the old belief"
    );
    let apr = w
        .believed_at(&ctx, dt("2026-04-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        apr,
        vec![new.clone()],
        "after the supersede: only its successor"
    );
    let at = w
        .believed_at(&ctx, dt("2026-03-01T00:00:00Z"))
        .await
        .unwrap();
    assert_eq!(
        at,
        vec![new],
        "at the supersede instant: the successor, half-open window"
    );

    fx.drop_db().await;
}

/// A world change inside a window that already ends later truncates that window at
/// `eff` and keeps the committed row on system time.
#[tokio::test]
async fn a_world_change_inside_a_closed_window_truncates_it_at_eff() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "ends late").await;
    rewrite_rows(
        &fx,
        &old,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-12-01T00:00:00"))],
    )
    .await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    fx.writer_stamping_at(mar1)
        .await
        .supersede(
            &ctx_at("agent-1", mar1),
            old.clone(),
            belief("sooner", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let (jan1, jan2, dec1) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-01-02T00:00:00Z"),
        dt("2026-12-01T00:00:00Z"),
    );
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![
            (jan1, None, jan1, Some(jan2)),
            (jan1, Some(mar1), mar1, None),
            (jan1, Some(dec1), jan2, Some(mar1)),
        ]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_refused_supersede_leaves_the_old_intervals_untouched() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);

    // Out of scope: another agent's private belief keeps its open interval.
    let theirs = assert_at(&w, "agent-2", "2026-01-01T00:00:00Z", "theirs").await;
    let before = validity_rows(&fx, &theirs).await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        theirs.clone(),
        belief("mine", "agent-1", 0.8),
        "takeover",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect_err("another agent's private belief cannot be superseded");
    assert_eq!(validity_rows(&fx, &theirs).await, before);
    assert!(before.iter().all(|r| r.3.is_none()), "{before:?}");

    // Superseded twice: the refused second attempt changes nothing.
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        old.clone(),
        belief("second", "agent-1", 0.8),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let before = validity_rows(&fx, &old).await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        old.clone(),
        belief("third", "agent-1", 0.8),
        "again",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect_err("a superseded belief cannot be superseded again");
    assert_eq!(validity_rows(&fx, &old).await, before);

    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_chain_gives_the_middle_belief_its_window() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "a").await;
    let b = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            a.clone(),
            belief("b", "agent-1", 0.8),
            "to b",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let c = w
        .supersede(
            &ctx_at("agent-1", dt("2026-05-01T00:00:00Z")),
            b.clone(),
            belief("c", "agent-1", 0.8),
            "to c",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-12-01T00:00:00Z"));
    for (at, want) in [
        ("2026-02-01T00:00:00Z", &a),
        ("2026-03-01T00:00:00Z", &b),
        ("2026-04-01T00:00:00Z", &b),
        ("2026-05-01T00:00:00Z", &c),
        ("2026-06-01T00:00:00Z", &c),
    ] {
        let got = w.believed_at(&ctx, dt(at)).await.unwrap();
        assert_eq!(got, vec![want.clone()], "as of {at}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_reads_across_a_supersede() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first view").await;
    let new = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            belief("revised view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let run = dt("2026-06-01T00:00:00Z");
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-02-01T00:00:00Z"), 5).await,
        vec![old]
    );
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-03-01T00:00:00Z"), 5).await,
        vec![new.clone()]
    );
    assert_eq!(
        recall_as_of(&w, "agent-1", run, dt("2026-04-01T00:00:00Z"), 5).await,
        vec![new]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_hides_another_agents_private_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-b", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(
        !got.contains(&private),
        "another agent's private belief must not appear in believed_at: {got:?}"
    );
    let own = w
        .believed_at(
            &ctx_at("agent-a", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(
        own.contains(&private),
        "the owner sees its private belief: {own:?}"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_lists_newest_valid_from_first() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let older = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("the older belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let newer = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-03-01T00:00:00Z")),
            belief_vis("the newer belief", "agent-a", 0.8, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-a", dt("2026-06-01T00:00:00Z")),
            dt("2026-04-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert_eq!(got, vec![newer, older]);

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_returns_a_team_belief_to_another_agent() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    observe_as(&w, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let team = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's team belief", "agent-a", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-b", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert_eq!(got, vec![team], "a team belief is visible to another agent");

    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_for_a_fresh_actor_sees_shared_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let shared = w
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's shared belief", "agent-a", 0.8, Visibility::Shared),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    let got = w
        .believed_at(
            &ctx_at("agent-never-wrote", dt("2026-06-01T00:00:00Z")),
            dt("2026-02-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert_eq!(got, vec![shared], "a fresh actor reads shared beliefs");

    fx.drop_db().await;
}
