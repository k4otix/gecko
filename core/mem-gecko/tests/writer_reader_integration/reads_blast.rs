//! The blast-radius preview: what `retract` would report, for any actor.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, BeliefState, Carry, DerivationMethod, EpistemicReader, EpistemicWriter, MemId,
    SupersedeMode, Visibility,
};
use mem_gecko::reads::{self, BlastPreviewView, ReadScope};

use super::reads_card::{concept, episode};
use super::reads_list::{agent_count, assert_as};
use super::support::{Fixture, belief_vis, ctx_at, dt};

async fn preview_as(fx: &Fixture, actor: &str, id: &str) -> Option<BlastPreviewView> {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, chrono::Utc::now());
    reads::blast_radius_preview(&scope, id).await.unwrap()
}

fn dependents(view: &BlastPreviewView) -> Vec<String> {
    view.dependents.iter().map(|d| d.id.clone()).collect()
}

async fn rest(w: &mem_gecko::MemWriter, actor: &str, resting: &MemId, on: &MemId) {
    w.rests_on(
        &ctx_at(actor, dt("2026-01-01T00:00:00Z")),
        resting.clone(),
        std::slice::from_ref(on),
    )
    .await
    .unwrap();
}

/// A team belief of `owner`'s derived from `source`.
async fn derived_from(w: &mem_gecko::MemWriter, owner: &str, text: &str, source: &MemId) -> MemId {
    w.assert_belief(
        &ctx_at(owner, dt("2026-01-01T00:00:00Z")),
        belief_vis(text, 0.5, Visibility::Team),
        std::slice::from_ref(source),
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

fn sorted(ids: Vec<MemId>) -> Vec<String> {
    let mut ids: Vec<String> = ids.into_iter().map(|m| m.0).collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn a_fresh_actor_previews_team_dependents() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let r = assert_as(&w, "a", "r", Visibility::Team).await;
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    rest(&w, "a", &d, &r).await;

    let view = preview_as(&fx, "nobody", &r.0).await.unwrap();
    assert_eq!(dependents(&view), vec![d.0.clone()]);
    assert_eq!(view.dependents[0].visibility, Visibility::Team);
    assert_eq!(agent_count(&fx, "nobody").await, 0);

    fx.drop_db().await;
}

/// R with a holding team dependent, a retracted team dependent and `b`'s private
/// dependent; returns `(r, holding)`.
async fn mixed(fx: &Fixture) -> (MemId, MemId) {
    let w = fx.writer(None);
    let r = assert_as(&w, "a", "r", Visibility::Team).await;
    let d1 = assert_as(&w, "a", "d1", Visibility::Team).await;
    let d2 = assert_as(&w, "a", "d2", Visibility::Team).await;
    let d3 = assert_as(&w, "b", "d3", Visibility::Private).await;
    rest(&w, "a", &d1, &r).await;
    rest(&w, "a", &d2, &r).await;
    rest(&w, "b", &d3, &r).await;
    w.retract(&ctx_at("a", dt("2026-01-01T00:00:00Z")), d2, None)
        .await
        .unwrap();
    (r, d1)
}

#[tokio::test]
async fn the_preview_matches_what_retract_reports() {
    for actor in ["nobody", "a"] {
        let fx = Fixture::new().await;
        let (r, d1) = mixed(&fx).await;
        let preview = dependents(&preview_as(&fx, actor, &r.0).await.unwrap());
        assert_eq!(preview, vec![d1.0.clone()], "{actor}");

        let w = fx.writer(None);
        let reported: Vec<String> = w
            .retract(&ctx_at(actor, chrono::Utc::now()), r.clone(), None)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.0)
            .collect();
        assert_eq!(
            reported, preview,
            "{actor}: retract reports what the preview showed"
        );
        fx.drop_db().await;
    }
}

#[tokio::test]
async fn a_dependent_through_a_hidden_belief_is_reported() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let r = assert_as(&w, "a", "r", Visibility::Team).await;
    let p = assert_as(&w, "b", "p", Visibility::Private).await;
    let d = assert_as(&w, "b", "d", Visibility::Team).await;
    rest(&w, "b", &p, &r).await;
    rest(&w, "b", &d, &p).await;

    let view = preview_as(&fx, "a", &r.0).await.unwrap();
    assert_eq!(dependents(&view), vec![d.0.clone()]);

    fx.drop_db().await;
}

#[tokio::test]
async fn missing_hidden_and_non_belief_targets_are_none() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let private = assert_as(&w, "a", "a private", Visibility::Private).await;
    let ep = episode(&w, "a").await;
    concept(&fx, "playbooks/a_concept").await;
    for id in [
        "mem/bel/01NOTHINGHERE0000000000000",
        &private.0,
        &ep.0,
        "playbooks/a_concept",
    ] {
        assert!(preview_as(&fx, "b", id).await.is_none(), "{id}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retracted_target_still_reports_its_state() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let r = assert_as(&w, "a", "r", Visibility::Team).await;
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    rest(&w, "a", &d, &r).await;
    w.retract(&ctx_at("a", dt("2026-01-01T00:00:00Z")), r.clone(), None)
        .await
        .unwrap();

    let view = preview_as(&fx, "a", &r.0).await.unwrap();
    assert_eq!(view.target.state, BeliefState::Retracted);
    assert!(!view.target.holds_now);
    assert_eq!(dependents(&view), vec![d.0.clone()]);

    fx.drop_db().await;
}

/// Regression test: a closure that nested a call per link ended the TypeDB server past
/// about 32 links.
/// catches: that recursion, and a closure that stops early or drops an edge kind.
#[tokio::test]
async fn a_sixty_link_chain_is_reported_whole() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let root = assert_as(&w, "a", "b0", Visibility::Team).await;
    let mut chain = vec![root.clone()];
    for i in 1..=60 {
        let text = format!("b{i}");
        let before = chain.last().unwrap().clone();
        let next = if i % 2 == 0 {
            derived_from(&w, "a", &text, &before).await
        } else {
            let next = assert_as(&w, "a", &text, Visibility::Team).await;
            rest(&w, "a", &next, &before).await;
            next
        };
        chain.push(next);
    }
    let mut want: Vec<String> = chain[1..].iter().map(|m| m.0.clone()).collect();
    want.sort();

    let mut previewed = dependents(&preview_as(&fx, "a", &root.0).await.unwrap());
    previewed.sort();
    assert_eq!(previewed, want);

    let reported = w
        .retract(&ctx_at("a", chrono::Utc::now()), root, None)
        .await
        .unwrap();
    assert_eq!(sorted(reported), want);

    fx.drop_db().await;
}

/// Corrects `old` as its owner, keeping what `carry` names.
async fn correct(w: &mem_gecko::MemWriter, old: &MemId, carry: Carry) -> MemId {
    w.supersede_with(
        &ctx_at("a", dt("2026-01-01T00:00:00Z")),
        old.clone(),
        belief_vis("restated", 0.5, Visibility::Team),
        "restated",
        SupersedeMode::Correction,
        None,
        carry,
    )
    .await
    .unwrap()
    .id
}

async fn promote(w: &mem_gecko::MemWriter, old: &MemId) -> MemId {
    let carry = Carry {
        assumptions: true,
        same_claim: true,
    };
    correct(w, old, carry).await
}

async fn radius(w: &mem_gecko::MemWriter, id: &MemId) -> Vec<String> {
    sorted(w.blast_radius(id.clone()).await.unwrap())
}

/// `d` is derived from `a`, not resting on it, so its promotion copies no link to `a` and
/// is reached only as a later version.
/// catches: a radius that follows a promotion one way only, that misses a promoted
/// dependent of a promoted belief, or that lists the new version under the old one.
#[tokio::test]
async fn a_radius_crosses_a_promotion_both_ways() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let e = assert_as(&w, "a", "e", Visibility::Team).await;
    let a = derived_from(&w, "a", "a", &e).await;
    let d = derived_from(&w, "a", "d", &a).await;
    let b = promote(&w, &a).await;

    assert_eq!(radius(&w, &b).await, sorted(vec![d.clone()]));
    assert_eq!(radius(&w, &a).await, sorted(vec![d.clone()]));
    assert_eq!(
        radius(&w, &e).await,
        sorted(vec![a.clone(), b.clone(), d.clone()])
    );

    let d2 = promote(&w, &d).await;
    assert_eq!(radius(&w, &b).await, sorted(vec![d, d2]));

    fx.drop_db().await;
}

/// catches: a radius that follows every supersession, forward or back.
#[tokio::test]
async fn a_plain_supersede_is_not_crossed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let a = assert_as(&w, "a", "a", Visibility::Team).await;
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    rest(&w, "a", &d, &a).await;

    correct(&w, &d, Carry::default()).await;
    assert_eq!(radius(&w, &a).await, sorted(vec![d]));

    let successor = correct(&w, &a, Carry::default()).await;
    assert!(radius(&w, &successor).await.is_empty());

    fx.drop_db().await;
}

/// The promoted belief is derived from `e`, not resting on it: a copied link would tie
/// every version to `e` directly.
/// catches: a walk over versions that nests a call per promotion, or stops at the first.
#[tokio::test]
async fn sixty_promotions_are_crossed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let e = assert_as(&w, "a", "e", Visibility::Team).await;
    let first = derived_from(&w, "a", "claim", &e).await;
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    rest(&w, "a", &d, &first).await;
    let mut newest = first;
    for _ in 0..60 {
        newest = promote(&w, &newest).await;
    }

    let mut previewed = dependents(&preview_as(&fx, "a", &e.0).await.unwrap());
    previewed.sort();
    assert_eq!(
        previewed,
        sorted(vec![newest.clone(), d.clone()]),
        "an earlier version no longer holds, so the preview leaves it out"
    );
    assert_eq!(
        radius(&w, &e).await.len(),
        62,
        "the first version, its sixty promotions and d"
    );
    let reported = w
        .retract(&ctx_at("a", chrono::Utc::now()), newest, None)
        .await
        .unwrap();
    assert_eq!(sorted(reported), sorted(vec![d]));

    fx.drop_db().await;
}
