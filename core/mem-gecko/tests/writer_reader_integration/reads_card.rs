//! The belief card: one not-found for every id the actor cannot open, and every
//! linked memory item filtered by visibility.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, EpisodeDraft, EpistemicWriter, MemId, SupersedeMode, Visibility,
};
use mem_gecko::reads::{self, BeliefCardView, ReadScope};

use super::reads_list::{agent_count, assert_as};
use super::support::{Fixture, belief_unscoped, belief_vis, ctx_at, dt, make_private};

const NOW: &str = "2026-06-01T00:00:00Z";

pub(crate) async fn card_as(fx: &Fixture, actor: &str, id: &str) -> Option<BeliefCardView> {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::belief_card(&scope, id).await.unwrap()
}

pub(crate) async fn episode(w: &mem_gecko::MemWriter, actor: &str) -> MemId {
    let at = dt("2026-01-01T00:00:00Z");
    w.observe(
        &ctx_at(actor, at),
        EpisodeDraft {
            text: format!("{actor} saw something"),
            event_time: at,
            ingest_time: at,
        },
    )
    .await
    .unwrap()
}

pub(crate) async fn concept(fx: &Fixture, id: &str) {
    fx.raw_write(&format!("insert $c isa concept, has concept-id \"{id}\";"))
        .await;
}

#[tokio::test]
async fn missing_hidden_and_non_belief_ids_are_all_none() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let private = assert_as(&w, "a", "a private", Visibility::Private).await;
    let t1 = assert_as(&w, "a", "t1", Visibility::Team).await;
    let t2 = assert_as(&w, "a", "t2", Visibility::Team).await;
    let ep = episode(&w, "a").await;
    let anomaly = w
        .contest(&ctx_at("a", dt("2026-01-01T00:00:00Z")), &[t1, t2])
        .await
        .unwrap();
    concept(&fx, "playbooks/a_concept").await;

    assert!(
        card_as(&fx, "a", &private.0).await.is_some(),
        "the owner opens it"
    );
    for id in [
        "mem/bel/01NOTHINGHERE0000000000000",
        &private.0,
        &ep.0,
        &anomaly.0,
        "playbooks/a_concept",
    ] {
        assert!(
            card_as(&fx, "b", id).await.is_none(),
            "{id} is not found for b"
        );
    }

    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_opens_a_team_card() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let actx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    let assumption = assert_as(&w, "a", "assumption", Visibility::Team).await;
    let peer = assert_as(&w, "a", "peer", Visibility::Team).await;
    w.rests_on(&actx, t.clone(), std::slice::from_ref(&assumption))
        .await
        .unwrap();
    w.contest(&actx, &[t.clone(), peer.clone()]).await.unwrap();
    let successor = w
        .supersede(
            &actx,
            t.clone(),
            belief_vis("t revised", 0.6, Visibility::Team),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;

    let card = card_as(&fx, "nobody", &t.0)
        .await
        .expect("a team card opens");
    assert_eq!(card.rests_on, vec![assumption.0.clone()]);
    assert_eq!(card.contradictions.len(), 1);
    assert_eq!(card.contradictions[0].peers, vec![peer.0.clone()]);
    assert_eq!(
        card.superseded_by.as_ref().map(|s| s.id.clone()),
        Some(successor.0.clone())
    );
    assert_eq!(
        agent_count(&fx, "nobody").await,
        0,
        "a read writes no agent"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn card_filters_every_linked_item() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let actx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let bctx = ctx_at("b", dt("2026-01-01T00:00:00Z"));
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    let p = assert_as(&w, "b", "b private", Visibility::Private).await;
    let e = episode(&w, "a").await;
    w.rests_on(&bctx, t.clone(), std::slice::from_ref(&p))
        .await
        .unwrap();
    w.rests_on(&actx, t.clone(), std::slice::from_ref(&e))
        .await
        .unwrap();
    let s = w
        .supersede(
            &bctx,
            t.clone(),
            belief_unscoped("b's replacement", 0.6),
            "b disagrees",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    make_private(&fx, &s).await;

    let as_a = card_as(&fx, "a", &t.0).await.unwrap();
    assert_eq!(as_a.rests_on, vec![e.0.clone()]);
    assert_eq!(as_a.superseded_by, None);
    let as_b = card_as(&fx, "b", &t.0).await.unwrap();
    assert_eq!(as_b.rests_on, vec![p.0.clone()]);
    assert_eq!(as_b.superseded_by.map(|l| l.id), Some(s.0.clone()));

    fx.drop_db().await;
}

#[tokio::test]
async fn card_intervals_are_sorted_and_retraction_names_its_run() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let actx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let old = assert_as(&w, "a", "old", Visibility::Team).await;
    let new = w
        .supersede(
            &actx,
            old.clone(),
            belief_vis("new", 0.6, Visibility::Team),
            "better evidence",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let rctx = ctx_at("a", dt("2026-02-01T00:00:00Z"));
    w.retract(&rctx, new.clone(), Some("wrong after all"))
        .await
        .unwrap();

    let card = card_as(&fx, "a", &new.0).await.unwrap();
    assert_eq!(card.supersedes.len(), 1);
    assert_eq!(card.supersedes[0].id, old.0);
    assert_eq!(
        card.supersedes[0].reason.as_deref(),
        Some("better evidence")
    );
    let retraction = card.retraction.expect("retracted");
    assert_eq!(retraction.run_id, rctx.run_id.to_string());
    assert_eq!(retraction.retractor, "a");
    assert_eq!(retraction.reason.as_deref(), Some("wrong after all"));
    let keys: Vec<_> = card
        .intervals
        .iter()
        .map(|i| (i.recorded_from, i.valid_from))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert!(!keys.is_empty());
    assert_eq!(keys, sorted);

    let old_card = card_as(&fx, "a", &old.0).await.unwrap();
    assert_eq!(old_card.superseded_by.map(|l| l.id), Some(new.0.clone()));

    fx.drop_db().await;
}

#[tokio::test]
async fn contradiction_with_no_visible_peer_is_omitted() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t3 = assert_as(&w, "a", "t3", Visibility::Team).await;
    let p = assert_as(&w, "b", "b private", Visibility::Private).await;
    w.contest(
        &ctx_at("b", dt("2026-01-01T00:00:00Z")),
        &[t3.clone(), p.clone()],
    )
    .await
    .unwrap();

    assert!(
        card_as(&fx, "a", &t3.0)
            .await
            .unwrap()
            .contradictions
            .is_empty()
    );
    let as_b = card_as(&fx, "b", &t3.0).await.unwrap();
    assert_eq!(as_b.contradictions.len(), 1);
    assert_eq!(as_b.contradictions[0].peers, vec![p.0.clone()]);

    fx.drop_db().await;
}

/// A regression pin: a database with no extension relations reads a card cleanly.
#[tokio::test]
async fn a_substrate_only_database_reads_a_card() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    assert!(
        card_as(&fx, "a", &t.0)
            .await
            .unwrap()
            .domain_edges
            .is_empty()
    );
    fx.drop_db().await;
}
