//! The anomaly queue: two visible claims across a hub's contradictions show it,
//! status from the claims' intervals, `known_at` dating, and one row per anomaly.

use std::num::NonZeroUsize;

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, BeliefDraft, DateTime, DerivationMethod, EpistemicWriter, MemId, SupersedeMode,
    Visibility,
};
use mem_gecko::reads::{self, AnomalyPage, AnomalyQuery, AnomalyRow, AnomalyStatus, ReadScope};

use super::reads_runs::{NOW, assert_in};
use super::support::{Fixture, belief_vis, ctx_at, dt, tql_dt};

const JAN1: &str = "2026-01-01T00:00:00Z";
const FEB1: &str = "2026-02-01T00:00:00Z";
const MAR1: &str = "2026-03-01T00:00:00Z";
const APR1: &str = "2026-04-01T00:00:00Z";

/// One page of the anomaly queue as `actor`.
async fn anomalies_as(fx: &Fixture, actor: &str, q: &AnomalyQuery) -> AnomalyPage {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::anomaly_list(&scope, q).await.unwrap()
}

fn query(status: Option<AnomalyStatus>, known_at: Option<DateTime>) -> AnomalyQuery {
    AnomalyQuery {
        status,
        known_at,
        limit: NonZeroUsize::new(100).unwrap(),
        cursor: None,
    }
}

/// Asserts a belief owned by `owner` with visibility `vis`, written at `at`.
async fn assert_vis(fx: &Fixture, owner: &str, at: &str, text: &str, vis: Visibility) -> MemId {
    let w = fx.writer_stamping_at(dt(at)).await;
    assert_in(&w, &ctx_at(owner, dt(at)), text, owner, vis).await
}

/// Asserts a belief owned by alice with visibility `vis`, written on Jan 1 and valid
/// until `until`.
async fn assert_until(fx: &Fixture, text: &str, vis: Visibility, until: &str) -> MemId {
    fx.writer_stamping_at(dt(JAN1))
        .await
        .assert_belief(
            &ctx_at("alice", dt(JAN1)),
            BeliefDraft {
                valid_to: Some(dt(until)),
                ..belief_vis(text, "alice", 0.8, vis)
            },
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert commits")
}

/// Contests `claims` as `actor`, stamped at `at`; returns the anomaly id.
async fn contest_at(fx: &Fixture, actor: &str, at: &str, claims: &[&MemId]) -> String {
    let claims: Vec<MemId> = claims.iter().map(|c| (*c).clone()).collect();
    fx.writer_stamping_at(dt(at))
        .await
        .contest(&ctx_at(actor, dt(at)), &claims)
        .await
        .expect("contest commits")
        .0
}

/// Adds a contradiction over `a` and `b` to hub `hub`, dated `at` when given.
async fn add_contradiction(fx: &Fixture, hub: &str, a: &MemId, b: &MemId, at: Option<&str>) {
    let dated = at
        .map(|t| format!(", has created-at {}", tql_dt(dt(t))))
        .unwrap_or_default();
    fx.raw_write(&format!(
        r#"match $x isa anomaly, has concept-id "{hub}";
             $a isa belief, has concept-id "{}"; $b isa belief, has concept-id "{}";
           insert contradiction (hub: $x, claim: $a, claim: $b){dated};"#,
        a.0, b.0
    ))
    .await;
}

fn ids(page: &AnomalyPage) -> Vec<String> {
    page.anomalies.iter().map(|a| a.id.clone()).collect()
}

/// `ids` newest first, the order the queue lists anomalies in.
fn newest_first(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids.reverse();
    ids
}

fn claim_ids(row: &AnomalyRow) -> Vec<String> {
    row.claims.iter().map(|c| c.id.clone()).collect()
}

fn sorted(ids: &[&MemId]) -> Vec<String> {
    let mut v: Vec<String> = ids.iter().map(|i| i.0.clone()).collect();
    v.sort();
    v
}

fn row<'a>(page: &'a AnomalyPage, id: &str) -> &'a AnomalyRow {
    page.anomalies
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("anomaly {id} is listed: {page:?}"))
}

/// Asserts that each `?status=` page holds exactly the anomalies of `page` with
/// that computed status.
async fn assert_status_filter_agrees(fx: &Fixture, actor: &str, known_at: Option<DateTime>) {
    let all = anomalies_as(fx, actor, &query(None, known_at)).await;
    for status in [AnomalyStatus::Active, AnomalyStatus::Resolved] {
        let filtered = anomalies_as(fx, actor, &query(Some(status), known_at)).await;
        let want: Vec<String> = all
            .anomalies
            .iter()
            .filter(|a| a.status == status)
            .map(|a| a.id.clone())
            .collect();
        assert_eq!(ids(&filtered), want, "status={}", status.as_str());
        assert_eq!(
            filtered.anomalies,
            all.anomalies
                .iter()
                .filter(|a| a.status == status)
                .cloned()
                .collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn an_anomaly_needs_two_visible_claims() {
    let fx = Fixture::new().await;
    let t1 = assert_vis(&fx, "alice", JAN1, "t1", Visibility::Team).await;
    let t2 = assert_vis(&fx, "alice", JAN1, "t2", Visibility::Team).await;
    let mine = assert_vis(&fx, "alice", JAN1, "mine", Visibility::Private).await;

    let one = contest_at(&fx, "alice", FEB1, &[&t1, &mine]).await;
    assert!(
        anomalies_as(&fx, "bob", &query(None, None))
            .await
            .anomalies
            .is_empty(),
        "one visible claim shows nothing"
    );
    assert_eq!(
        ids(&anomalies_as(&fx, "alice", &query(None, None)).await),
        vec![one.clone()]
    );

    let two = contest_at(&fx, "alice", FEB1, &[&t1, &t2, &mine]).await;
    let page = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert_eq!(ids(&page), vec![two.clone()]);
    let r = &page.anomalies[0];
    assert_eq!(claim_ids(r), sorted(&[&t1, &t2]), "only the visible claims");
    assert!(r.claims.iter().all(|c| c.contested));
    assert_eq!(r.status, AnomalyStatus::Active);
    assert_eq!(r.created_at, Some(dt(FEB1)));
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    fx.drop_db().await;
}

#[tokio::test]
async fn status_comes_from_intervals() {
    let fx = Fixture::new().await;
    let a = assert_vis(&fx, "alice", JAN1, "a", Visibility::Team).await;
    let b = assert_vis(&fx, "alice", JAN1, "b", Visibility::Team).await;
    let c = assert_vis(&fx, "alice", JAN1, "c", Visibility::Team).await;
    let d = assert_until(&fx, "d", Visibility::Team, MAR1).await;
    let ab = contest_at(&fx, "alice", FEB1, &[&a, &b]).await;
    // A world change taking effect after now leaves `a` holding now.
    fx.writer_stamping_at(dt(MAR1))
        .await
        .supersede(
            &ctx_at("alice", dt("2026-09-01T00:00:00Z")),
            a.clone(),
            belief_vis("a later", "alice", 0.8, Visibility::Team),
            "changes in september",
            SupersedeMode::WorldChange,
        )
        .await
        .expect("supersede commits");
    let cd = contest_at(&fx, "alice", FEB1, &[&c, &d]).await;

    let page = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert_eq!(ids(&page), newest_first(vec![cd.clone(), ab.clone()]));
    assert_eq!(row(&page, &ab).status, AnomalyStatus::Active);
    assert_eq!(row(&page, &cd).status, AnomalyStatus::Resolved);
    let resolved = anomalies_as(&fx, "bob", &query(Some(AnomalyStatus::Resolved), None)).await;
    assert_eq!(ids(&resolved), vec![cd.clone()]);
    let active = anomalies_as(&fx, "bob", &query(Some(AnomalyStatus::Active), None)).await;
    assert_eq!(ids(&active), vec![ab.clone()]);
    // As recorded on Feb 1, `d` still held then.
    let then = anomalies_as(&fx, "bob", &query(None, Some(dt(FEB1)))).await;
    assert_eq!(row(&then, &cd).status, AnomalyStatus::Active);
    assert_status_filter_agrees(&fx, "bob", None).await;
    assert_status_filter_agrees(&fx, "bob", Some(dt(FEB1))).await;
    fx.drop_db().await;
}

#[tokio::test]
async fn known_at_excludes_later_and_undated_contradictions() {
    let fx = Fixture::new().await;
    let team = |t: &'static str| assert_vis(&fx, "alice", JAN1, t, Visibility::Team);
    let (u1, u2) = (team("u1").await, team("u2").await);
    let (l1, l2) = (team("l1").await, team("l2").await);
    let (m1, m2, m3, m4) = (
        team("m1").await,
        team("m2").await,
        team("m3").await,
        team("m4").await,
    );
    let (n1, n2) = (team("n1").await, team("n2").await);
    let np1 = assert_vis(&fx, "alice", JAN1, "np1", Visibility::Private).await;
    let np2 = assert_vis(&fx, "alice", JAN1, "np2", Visibility::Private).await;

    // An undated contradiction on a raw-seeded hub.
    let undated = "mem/anom/00000000000000000000000001";
    fx.raw_seed(&format!(
        r#"match $a isa belief, has concept-id "{}"; $b isa belief, has concept-id "{}";
           insert $x isa anomaly, has concept-id "{undated}";
                  contradiction (hub: $x, claim: $a, claim: $b);"#,
        u1.0, u2.0
    ))
    .await;
    let later = contest_at(&fx, "alice", APR1, &[&l1, &l2]).await;
    // C1 before known_at, C2 after it, on one hub.
    let mixed = contest_at(&fx, "alice", FEB1, &[&m1, &m2]).await;
    add_contradiction(&fx, &mixed, &m3, &m4, Some(APR1)).await;
    // One visible claim in each of two dated contradictions.
    let union = contest_at(&fx, "alice", FEB1, &[&n1, &np1]).await;
    add_contradiction(&fx, &union, &n2, &np2, Some(FEB1)).await;

    let kt = Some(dt(MAR1));
    let page = anomalies_as(&fx, "bob", &query(None, kt)).await;
    let want = newest_first(vec![mixed.clone(), union.clone()]);
    assert_eq!(ids(&page), want, "no undated or later contradiction counts");
    let m = row(&page, &mixed);
    assert_eq!(claim_ids(m), sorted(&[&m1, &m2]), "claims from C1 only");
    assert_eq!(m.created_at, Some(dt(FEB1)));
    let n = row(&page, &union);
    assert_eq!(
        claim_ids(n),
        sorted(&[&n1, &n2]),
        "the union of its contradictions"
    );
    assert_eq!(n.status, AnomalyStatus::Active);
    assert_status_filter_agrees(&fx, "bob", kt).await;

    let now = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert!(now.anomalies.iter().any(|a| a.id == later));
    let u = row(&now, undated);
    assert_eq!(u.created_at, None, "an undated contradiction gives no time");
    assert_eq!(u.run_id.as_deref(), Some("seed-run"));
    let m = row(&now, &mixed);
    assert_eq!(claim_ids(m), sorted(&[&m1, &m2, &m3, &m4]));
    assert_eq!(
        m.created_at,
        Some(dt(FEB1)),
        "the earliest dated contradiction"
    );
    assert_status_filter_agrees(&fx, "bob", None).await;
    fx.drop_db().await;
}

#[tokio::test]
async fn a_six_claim_anomaly_takes_one_row() {
    let fx = Fixture::new().await;
    let mut beliefs = Vec::new();
    for i in 0..10 {
        beliefs.push(assert_vis(&fx, "alice", JAN1, &format!("b{i}"), Visibility::Team).await);
    }
    let first = contest_at(&fx, "alice", FEB1, &[&beliefs[0], &beliefs[1]]).await;
    let second = contest_at(&fx, "alice", FEB1, &[&beliefs[2], &beliefs[3]]).await;
    let six: Vec<&MemId> = beliefs[4..10].iter().collect();
    let big = contest_at(&fx, "alice", FEB1, &six).await;

    let q = AnomalyQuery {
        limit: NonZeroUsize::new(2).unwrap(),
        ..query(None, None)
    };
    let order = newest_first(vec![first, second, big.clone()]);
    let page = anomalies_as(&fx, "bob", &q).await;
    assert_eq!(ids(&page), order[..2].to_vec());
    assert!(page.has_more);
    assert_eq!(page.next_cursor, Some(order[1].clone()));
    let next = anomalies_as(
        &fx,
        "bob",
        &AnomalyQuery {
            cursor: page.next_cursor.clone(),
            ..q
        },
    )
    .await;
    assert_eq!(ids(&next), order[2..].to_vec());
    assert!(!next.has_more);
    let listed: Vec<&AnomalyRow> = page.anomalies.iter().chain(&next.anomalies).collect();
    let six_row = listed
        .iter()
        .find(|r| r.id == big)
        .expect("the six-claim anomaly is listed");
    assert_eq!(claim_ids(six_row), sorted(&six));
    assert_eq!(next.next_cursor, None);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_sees_a_team_anomaly() {
    let fx = Fixture::new().await;
    let t1 = assert_vis(&fx, "alice", JAN1, "t1", Visibility::Team).await;
    let t2 = assert_vis(&fx, "alice", JAN1, "t2", Visibility::Team).await;
    let ctx = ctx_at("alice", dt(FEB1));
    let anomaly = fx
        .writer_stamping_at(dt(FEB1))
        .await
        .contest(&ctx, &[t1.clone(), t2.clone()])
        .await
        .unwrap();

    let page = anomalies_as(&fx, "fresh-actor", &query(None, None)).await;
    assert_eq!(ids(&page), vec![anomaly.0]);
    let r = &page.anomalies[0];
    assert_eq!(r.run_id, Some(ctx.run_id.to_string()));
    assert_eq!(r.condition, None);
    assert_eq!(r.created_at, Some(dt(FEB1)));
    assert_eq!(r.status, AnomalyStatus::Active);
    assert_eq!(claim_ids(r), sorted(&[&t1, &t2]));
    assert!(r.claims.iter().all(|c| c.contested && c.holds_now));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_hidden_claim_never_sets_status() {
    let fx = Fixture::new().await;
    let live = assert_vis(&fx, "alice", JAN1, "live", Visibility::Team).await;
    let expired = assert_until(&fx, "expired", Visibility::Team, MAR1).await;
    let mine = assert_vis(&fx, "alice", JAN1, "mine", Visibility::Private).await;
    let hub = contest_at(&fx, "alice", FEB1, &[&live, &expired, &mine]).await;

    let bob = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert_eq!(claim_ids(row(&bob, &hub)), sorted(&[&live, &expired]));
    assert_eq!(
        row(&bob, &hub).status,
        AnomalyStatus::Resolved,
        "alice's private claim does not hold for bob"
    );
    let alice = anomalies_as(&fx, "alice", &query(None, None)).await;
    assert_eq!(row(&alice, &hub).status, AnomalyStatus::Active);
    assert_status_filter_agrees(&fx, "bob", None).await;
    assert_status_filter_agrees(&fx, "alice", None).await;
    fx.drop_db().await;
}

#[tokio::test]
async fn a_hidden_contradiction_never_dates_an_anomaly() {
    let fx = Fixture::new().await;
    let t1 = assert_vis(&fx, "alice", JAN1, "t1", Visibility::Team).await;
    let t2 = assert_vis(&fx, "alice", JAN1, "t2", Visibility::Team).await;
    let p1 = assert_vis(&fx, "alice", JAN1, "p1", Visibility::Private).await;
    let p2 = assert_vis(&fx, "alice", JAN1, "p2", Visibility::Private).await;
    let hub = contest_at(&fx, "alice", APR1, &[&t1, &t2]).await;
    add_contradiction(&fx, &hub, &p1, &p2, Some(FEB1)).await;

    let bob = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert_eq!(claim_ids(row(&bob, &hub)), sorted(&[&t1, &t2]));
    assert_eq!(row(&bob, &hub).created_at, Some(dt(APR1)));
    let alice = anomalies_as(&fx, "alice", &query(None, None)).await;
    assert_eq!(claim_ids(row(&alice, &hub)), sorted(&[&t1, &t2, &p1, &p2]));
    assert_eq!(row(&alice, &hub).created_at, Some(dt(FEB1)));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_later_contradiction_never_sets_status_as_of() {
    let fx = Fixture::new().await;
    let gone = assert_until(&fx, "gone", Visibility::Team, "2026-02-15T00:00:00Z").await;
    let kept = assert_vis(&fx, "alice", JAN1, "kept", Visibility::Team).await;
    let y1 = assert_vis(&fx, "alice", JAN1, "y1", Visibility::Team).await;
    let y2 = assert_vis(&fx, "alice", JAN1, "y2", Visibility::Team).await;
    let hub = contest_at(&fx, "alice", FEB1, &[&gone, &kept]).await;
    add_contradiction(&fx, &hub, &y1, &y2, Some(APR1)).await;

    let kt = Some(dt(MAR1));
    let then = anomalies_as(&fx, "bob", &query(None, kt)).await;
    assert_eq!(claim_ids(row(&then, &hub)), sorted(&[&gone, &kept]));
    assert_eq!(
        row(&then, &hub).status,
        AnomalyStatus::Resolved,
        "only C1 counts as of Mar 1, and `gone` no longer held then"
    );
    let resolved = anomalies_as(&fx, "bob", &query(Some(AnomalyStatus::Resolved), kt)).await;
    assert_eq!(ids(&resolved), vec![hub.clone()]);
    assert_status_filter_agrees(&fx, "bob", kt).await;

    let now = anomalies_as(&fx, "bob", &query(None, None)).await;
    assert_eq!(
        row(&now, &hub).status,
        AnomalyStatus::Active,
        "kept, y1 and y2 hold now"
    );
    assert_status_filter_agrees(&fx, "bob", None).await;
    fx.drop_db().await;
}
