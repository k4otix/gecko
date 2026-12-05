//! The belief diff between two recorded times: what was added and removed, each
//! with its cause, the caps and totals, and visibility.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, BeliefDraft, DerivationMethod, EpistemicWriter, MemId, SupersedeMode, Visibility,
};
use mem_gecko::reads::{
    self, AddedCause, BeliefDiff, DIFF_CAP, DiffQuery, ReadScope, RemovedCause,
};

use super::reads_runs::NOW;
use super::support::{Fixture, belief_vis, ctx_at, dt};

const T0: &str = "2026-01-01T00:00:00Z";
const T0B: &str = "2026-01-15T00:00:00Z";
const T1: &str = "2026-02-01T00:00:00Z";
const T2: &str = "2026-03-01T00:00:00Z";
const T2B: &str = "2026-03-15T00:00:00Z";
const T3: &str = "2026-04-01T00:00:00Z";
const T4: &str = "2026-05-01T00:00:00Z";

/// The diff `q` read as `actor`.
async fn diff_as(fx: &Fixture, actor: &str, q: &DiffQuery) -> BeliefDiff {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::belief_diff(&scope, q).await.unwrap()
}

fn window(from: &str, to: &str) -> DiffQuery {
    DiffQuery {
        from: dt(from),
        to: dt(to),
        as_of: None,
    }
}

/// Asserts `draft` as `owner`, stamped at `stamp`, in a run occurring at `stamp`.
async fn assert_draft(fx: &Fixture, owner: &str, stamp: &str, draft: BeliefDraft) -> MemId {
    fx.writer_stamping_at(dt(stamp))
        .await
        .assert_belief(
            &ctx_at(owner, dt(stamp)),
            draft,
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert commits")
}

/// A team belief owned by alice, holding over `[valid_from, valid_to)` when given.
fn team(text: &str, valid_from: Option<&str>, valid_to: Option<&str>) -> BeliefDraft {
    BeliefDraft {
        valid_from: valid_from.map(dt),
        valid_to: valid_to.map(dt),
        ..belief_vis(text, "alice", 0.8, Visibility::Team)
    }
}

/// Supersedes `old` as alice, stamped at `stamp`, effective at `effective`.
async fn supersede_at(
    fx: &Fixture,
    stamp: &str,
    effective: &str,
    old: &MemId,
    mode: SupersedeMode,
) -> MemId {
    fx.writer_stamping_at(dt(stamp))
        .await
        .supersede(
            &ctx_at("alice", dt(effective)),
            old.clone(),
            belief_vis("successor", "alice", 0.8, Visibility::Team),
            "changed",
            mode,
        )
        .await
        .expect("supersede commits")
        .id
}

/// Retracts `id` as alice, stamped at `stamp`.
async fn retract_at(fx: &Fixture, stamp: &str, id: &MemId) {
    fx.writer_stamping_at(dt(stamp))
        .await
        .retract(&ctx_at("alice", dt(stamp)), id.clone(), Some("withdrawn"))
        .await
        .expect("retract commits");
}

fn added(d: &BeliefDiff) -> Vec<(String, AddedCause)> {
    d.added
        .iter()
        .map(|a| (a.row.id.clone(), a.cause))
        .collect()
}

fn removed(d: &BeliefDiff) -> Vec<(String, RemovedCause)> {
    d.removed
        .iter()
        .map(|r| (r.row.id.clone(), r.cause))
        .collect()
}

/// `pairs` in id-descending order, as the diff lists them.
fn desc<C>(mut pairs: Vec<(String, C)>) -> Vec<(String, C)> {
    pairs.sort_by(|a, b| b.0.cmp(&a.0));
    pairs
}

/// One belief for each cause over the window `(T1, T3)`.
struct Causes {
    learned: MemId,
    retracted: MemId,
    superseded: MemId,
    successor: MemId,
    expired: MemId,
    effective: MemId,
}

async fn seed_causes(fx: &Fixture) -> Causes {
    let retracted = assert_draft(fx, "alice", T0, team("retracted", None, None)).await;
    let superseded = assert_draft(fx, "alice", T0, team("superseded", None, None)).await;
    let expired = assert_draft(fx, "alice", T0, team("expired", None, Some(T2))).await;
    let effective = assert_draft(fx, "alice", T0, team("effective", Some(T2), None)).await;
    let learned = assert_draft(fx, "alice", T2, team("learned", None, None)).await;
    retract_at(fx, T2, &retracted).await;
    let successor = supersede_at(fx, T2, T2, &superseded, SupersedeMode::Correction).await;
    Causes {
        learned,
        retracted,
        superseded,
        successor,
        expired,
        effective,
    }
}

#[tokio::test]
async fn each_cause_is_reported() {
    let fx = Fixture::new().await;
    let c = seed_causes(&fx).await;

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(
        added(&d),
        desc(vec![
            (c.learned.0.clone(), AddedCause::Learned),
            (c.successor.0.clone(), AddedCause::Learned),
            (c.effective.0.clone(), AddedCause::BecameEffective),
        ])
    );
    assert_eq!(
        removed(&d),
        desc(vec![
            (c.retracted.0.clone(), RemovedCause::Retracted),
            (c.superseded.0.clone(), RemovedCause::Superseded),
            (c.expired.0.clone(), RemovedCause::Expired),
        ])
    );
    assert_eq!((d.added_total, d.removed_total, d.truncated), (3, 3, false));
    let learned = d.added.iter().find(|a| a.row.id == c.learned.0).unwrap();
    assert_eq!(learned.row.text.as_deref(), Some("learned"));
    assert_eq!(learned.row.recorded_from, Some(dt(T2)));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retraction_after_to_leaves_expired() {
    let fx = Fixture::new().await;
    let b = assert_draft(&fx, "alice", T0, team("ends", None, Some(T2))).await;
    retract_at(&fx, T4, &b).await;

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert!(d.added.is_empty(), "{:?}", d.added);
    assert_eq!(removed(&d), vec![(b.0.clone(), RemovedCause::Expired)]);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersession_after_to_leaves_expired() {
    let fx = Fixture::new().await;
    let b = assert_draft(&fx, "alice", T0, team("ends", None, Some(T2))).await;
    supersede_at(&fx, T4, T4, &b, SupersedeMode::Correction).await;

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(removed(&d), vec![(b.0.clone(), RemovedCause::Expired)]);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_before_from_taking_effect_inside_is_superseded() {
    let fx = Fixture::new().await;
    let b = assert_draft(&fx, "alice", T0, team("fact", None, None)).await;
    let n = supersede_at(&fx, T0B, T2, &b, SupersedeMode::WorldChange).await;

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(removed(&d), vec![(b.0.clone(), RemovedCause::Superseded)]);
    assert_eq!(added(&d), vec![(n.0.clone(), AddedCause::BecameEffective)]);
    fx.drop_db().await;
}

#[tokio::test]
async fn expiry_then_retraction_inside_the_window_is_retracted() {
    let fx = Fixture::new().await;
    let b = assert_draft(&fx, "alice", T0, team("ends", None, Some(T2))).await;
    retract_at(&fx, T2B, &b).await;

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(removed(&d), vec![(b.0.clone(), RemovedCause::Retracted)]);
    fx.drop_db().await;
}

#[tokio::test]
async fn with_as_of_only_knowledge_changes() {
    let fx = Fixture::new().await;
    let c = seed_causes(&fx).await;

    let q = DiffQuery {
        as_of: Some(dt("2026-03-02T00:00:00Z")),
        ..window(T1, T3)
    };
    let d = diff_as(&fx, "alice", &q).await;
    assert_eq!(
        added(&d),
        desc(vec![
            (c.learned.0.clone(), AddedCause::Learned),
            (c.successor.0.clone(), AddedCause::Learned),
        ])
    );
    assert_eq!(
        removed(&d),
        desc(vec![
            (c.retracted.0.clone(), RemovedCause::Retracted),
            (c.superseded.0.clone(), RemovedCause::Superseded),
        ])
    );
    for id in [&c.expired, &c.effective] {
        assert!(!d.added.iter().any(|a| a.row.id == id.0), "{id:?}");
        assert!(!d.removed.iter().any(|r| r.row.id == id.0), "{id:?}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn caps_and_exact_totals() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt(T2)).await;
    let mut ids = Vec::new();
    for i in 0..105 {
        let id = w
            .assert_belief(
                &ctx_at("alice", dt(T2)),
                team(&format!("b{i}"), None, None),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .expect("assert commits");
        ids.push(id.0);
    }
    ids.sort_by(|a, b| b.cmp(a));

    let d = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(d.added.len(), DIFF_CAP);
    assert_eq!(d.added_total, 105);
    assert!(d.truncated);
    assert!(d.removed.is_empty());
    assert_eq!(d.removed_total, 0);
    let got: Vec<String> = d.added.iter().map(|a| a.row.id.clone()).collect();
    assert_eq!(got, ids[..DIFF_CAP]);
    assert!(d.added.iter().all(|a| a.cause == AddedCause::Learned));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_diffs_team_beliefs() {
    let fx = Fixture::new().await;
    let gone = assert_draft(&fx, "alice", T0, team("gone", None, None)).await;
    let new = assert_draft(&fx, "alice", T2, team("new", None, None)).await;
    retract_at(&fx, T2, &gone).await;

    let d = diff_as(&fx, "nobody", &window(T1, T3)).await;
    assert_eq!(added(&d), vec![(new.0.clone(), AddedCause::Learned)]);
    assert_eq!(removed(&d), vec![(gone.0.clone(), RemovedCause::Retracted)]);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_hidden_belief_is_never_in_a_diff() {
    let fx = Fixture::new().await;
    let private = |text: &str, valid_to: Option<&str>| BeliefDraft {
        valid_to: valid_to.map(dt),
        ..belief_vis(text, "alice", 0.8, Visibility::Private)
    };
    let shown = assert_draft(&fx, "alice", T2, team("shown", None, None)).await;
    let hidden = assert_draft(&fx, "alice", T2, private("hidden", None)).await;
    let hidden_gone = assert_draft(&fx, "alice", T0, private("hidden gone", Some(T2))).await;

    let bob = diff_as(&fx, "bob", &window(T1, T3)).await;
    assert_eq!(added(&bob), vec![(shown.0.clone(), AddedCause::Learned)]);
    assert!(bob.removed.is_empty(), "{:?}", bob.removed);
    assert_eq!((bob.added_total, bob.removed_total), (1, 0));

    let alice = diff_as(&fx, "alice", &window(T1, T3)).await;
    assert_eq!(
        added(&alice),
        desc(vec![
            (shown.0.clone(), AddedCause::Learned),
            (hidden.0.clone(), AddedCause::Learned),
        ])
    );
    assert_eq!(
        removed(&alice),
        vec![(hidden_gone.0.clone(), RemovedCause::Expired)]
    );
    fx.drop_db().await;
}
