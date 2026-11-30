//! Reads over interval rows, the link op's guards, the skew guard, and the belief-state and index-membership invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::{
    DateTime, DerivationMethod, EpistemicReader, EpistemicWriter, MemId, SupersedeMode, Visibility,
};
use mem_gecko::MemWriter;

use super::support::{
    Fixture, all_validity_rows, assert_at, belief, belief_ids, belief_state, belief_vis, closed_at,
    ctx_at, dt, late_world_change, observe_as, recall_as_of, retractions_of, rewrite_rows,
    storage_msg, supersessions_of, tql_dt, validity_rows,
};

// ── Reads over intervals, and the link op's guards ───────────────────────────

#[tokio::test]
async fn believed_at_reads_current_knowledge_from_intervals() {
    let fx = Fixture::new().await;
    let (b1, b2, _) = late_world_change(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    let withdrawn = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "withdrawn later").await;
    fx.writer_stamping_at(dt("2026-05-01T00:00:00Z"))
        .await
        .retract(
            &ctx_at("agent-1", dt("2026-05-01T00:00:00Z")),
            withdrawn,
            None,
        )
        .await
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    for (at, want) in [
        ("2025-12-31T00:00:00Z", vec![]),
        ("2026-01-01T00:00:00Z", vec![b1.clone()]),
        ("2026-02-10T00:00:00Z", vec![b1.clone()]),
        ("2026-02-15T00:00:00Z", vec![b2.clone()]),
        ("2026-02-25T00:00:00Z", vec![b2.clone()]),
    ] {
        assert_eq!(
            w.believed_at(&ctx, dt(at)).await.unwrap(),
            want,
            "as now known, at {at}"
        );
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_at_agrees_with_holds_at() {
    let fx = Fixture::new().await;
    late_world_change(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    let withdrawn = assert_at(&w, "agent-1", "2026-01-10T00:00:00Z", "withdrawn").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-04-01T00:00:00Z")),
        withdrawn,
        None,
    )
    .await
    .unwrap();
    let worlds = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-01-10T00:00:00Z",
        "2026-02-14T23:59:59Z",
        "2026-02-15T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-15T00:00:00Z",
        "2026-04-01T00:00:00Z",
    ];
    let mut nonempty = 0;
    for vt in worlds {
        let vt = dt(vt);
        let scan = belief_ids(
            &fx,
            &format!("match let $b in believed-at({});", tql_dt(vt)),
        )
        .await;
        let held = belief_ids(
            &fx,
            &format!("match $b isa belief; true == holds-at($b, {});", tql_dt(vt)),
        )
        .await;
        assert_eq!(scan, held, "believed-at({vt}) is the beliefs holding then");
        nonempty += usize::from(!scan.is_empty());
    }
    assert!(nonempty > 0, "some points hold a belief");
    fx.drop_db().await;
}

/// The concept-ids of every belief titled `title`.
async fn titled(fx: &Fixture, title: &str) -> Vec<String> {
    belief_ids(fx, &format!(r#"match $b isa belief, has title "{title}";"#)).await
}

#[tokio::test]
async fn a_world_change_outside_the_old_window_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let later = assert_at(&w, "agent-1", "2026-03-01T00:00:00Z", "begins in march").await;
    let ended = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "ended in feb").await;
    rewrite_rows(
        &fx,
        &ended,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-02-01T00:00:00"))],
    )
    .await;
    let before = all_validity_rows(&fx).await;
    let w = fx.writer_stamping_at(dt("2026-04-01T00:00:00Z")).await;
    for (old, eff) in [
        (&later, "2026-01-15T00:00:00Z"),
        (&ended, "2026-03-01T00:00:00Z"),
        (&ended, "2026-02-01T00:00:00Z"),
    ] {
        let msg = storage_msg(
            w.supersede(
                &ctx_at("agent-1", dt(eff)),
                old.clone(),
                belief("successor", "agent-1", 0.8),
                "changed",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .expect_err("a world change outside the old window is refused"),
        );
        for want in [
            old.0.as_str(),
            "does not hold at the effective time",
            "use mode correction",
            "nothing was committed",
        ] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
        assert_eq!(belief_state(&fx, old).await, "asserted");
        assert_eq!(supersessions_of(&fx, old).await, 0);
    }
    assert_eq!(all_validity_rows(&fx).await, before, "no interval changed");
    assert!(titled(&fx, "successor").await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn a_close_stamped_before_an_open_row_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    let b = assert_at(
        &fx.writer_stamping_at(mar1).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "recorded on the later clock",
    )
    .await;
    let before = all_validity_rows(&fx).await;
    // A second handle on the database whose clock reads earlier.
    let early = fx.writer_stamping_at(dt("2026-02-01T00:00:00Z")).await;
    let refused = [
        early
            .retract(
                &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
                b.clone(),
                None,
            )
            .await
            .expect_err("a retract stamped before the open row is refused"),
        early
            .supersede(
                &ctx_at("agent-1", dt("2026-01-15T00:00:00Z")),
                b.clone(),
                belief("successor", "agent-1", 0.8),
                "changed",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .expect_err("a supersede stamped before the open row is refused"),
    ];
    for err in refused {
        let msg = storage_msg(err);
        for want in [
            b.0.as_str(),
            "was recorded after this write's clock (clock skew)",
            "nothing was committed",
        ] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
    }
    assert_eq!(all_validity_rows(&fx).await, before, "no interval changed");
    assert_eq!(belief_state(&fx, &b).await, "asserted");
    assert!(retractions_of(&fx, &b).await.is_empty());
    assert_eq!(supersessions_of(&fx, &b).await, 0);
    assert!(titled(&fx, "successor").await.is_empty());

    // A stamp equal to the open row's recorded-from is not skew.
    fx.writer_stamping_at(mar1)
        .await
        .retract(&ctx_at("agent-1", mar1), b.clone(), None)
        .await
        .expect("an equal stamp passes the skew guard");
    assert_eq!(closed_at(&fx, &b).await, vec![mar1]);
    fx.drop_db().await;
}

#[tokio::test]
async fn two_runs_in_one_process_never_trip_the_skew_guard() {
    use gecko_engine::db::write_stamp::StepClock;

    let fx = Fixture::new().await;
    // A clock that runs backwards between readings.
    let t = dt("2026-03-08T07:30:00Z");
    let clock = Arc::new(StepClock::new(vec![
        t + chrono::Duration::seconds(10),
        t,
        t + chrono::Duration::seconds(5),
        t + chrono::Duration::seconds(1),
    ]));
    let handle = fx
        .shared
        .lock()
        .await
        .graph_handle()
        .await
        .expect("graph handle")
        .with_clock(clock);
    let run = |h: gecko_engine::db::router::GraphHandle| {
        MemWriter::new(Arc::new(RouterGraphStore::from_handle(h)), None, None)
    };
    let (first, second) = (run(handle.clone()), run(handle));
    let jan1 = "2026-01-01T00:00:00Z";
    let b1 = assert_at(&first, "agent-1", jan1, "first run's view").await;
    let c = assert_at(&first, "agent-1", jan1, "first run's other view").await;
    second
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            b1.clone(),
            belief("second run's view", "agent-1", 0.8),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("a later run supersedes on the shared stamper");
    second
        .retract(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            c.clone(),
            None,
        )
        .await
        .expect("a later run retracts on the shared stamper");
    for id in [&b1, &c] {
        for (_, _, rf, rt) in validity_rows(&fx, id).await {
            if let Some(rt) = rt {
                assert!(rt > rf, "a closed row has a non-empty system window");
            }
        }
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn the_skew_refusal_does_not_reveal_an_invisible_belief() {
    let fx = Fixture::new().await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    let late = fx.writer_stamping_at(mar1).await;
    observe_as(&late, "agent-b", dt("2026-01-01T00:00:00Z")).await;
    let private = late
        .assert_belief(
            &ctx_at("agent-a", dt("2026-01-01T00:00:00Z")),
            belief_vis("a's private belief", "agent-a", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let early = fx.writer_stamping_at(dt("2026-02-01T00:00:00Z")).await;
    let ctx = ctx_at("agent-b", dt("2026-01-15T00:00:00Z"));
    let missing = MemId::new("mem/bel/NOPE");
    let words = |id: &MemId, msg: String| msg.replace(&id.0, "<id>");
    let retract = |id: MemId| {
        let early = &early;
        let ctx = &ctx;
        async move { storage_msg(early.retract(ctx, id, None).await.expect_err("refused")) }
    };
    let supersede = |id: MemId| {
        let early = &early;
        let ctx = &ctx;
        async move {
            storage_msg(
                early
                    .supersede(
                        ctx,
                        id,
                        belief("takeover", "agent-b", 0.5),
                        "takeover",
                        SupersedeMode::WorldChange,
                    )
                    .await
                    .map(|s| s.id)
                    .expect_err("refused"),
            )
        }
    };
    let hidden = retract(private.clone()).await;
    assert!(
        hidden.contains("not a current belief visible to the caller"),
        "{hidden}"
    );
    assert!(!hidden.contains("clock skew"), "{hidden}");
    assert_eq!(
        words(&private, hidden),
        words(&missing, retract(missing.clone()).await),
        "a retract refusal does not reveal whether the belief exists"
    );
    let hidden = supersede(private.clone()).await;
    assert!(
        hidden.contains("not a current belief visible to the caller"),
        "{hidden}"
    );
    assert!(!hidden.contains("clock skew"), "{hidden}");
    assert_eq!(
        words(&private, hidden),
        words(&missing, supersede(missing.clone()).await),
        "a supersede refusal does not reveal whether the belief exists"
    );
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_recall_sorts_by_the_answering_intervals_start() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let moved = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "held twice").await;
    let steady = assert_at(&w, "agent-1", "2026-02-01T00:00:00Z", "held since feb").await;
    // Learned on Mar 15: `moved` stopped holding on Mar 1 and held again from Apr 1.
    rewrite_rows(
        &fx,
        &moved,
        "2026-03-15T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-03-01T00:00:00")),
            ("2026-04-01T00:00:00", None),
        ],
    )
    .await;
    let run = dt("2026-06-01T00:00:00Z");
    let ctx = ctx_at("agent-1", run);
    let may1 = dt("2026-05-01T00:00:00Z");
    let now_known = vec![moved.clone(), steady.clone()];
    assert_eq!(
        w.believed_at(&ctx, may1).await.unwrap(),
        now_known,
        "now known: moved holds from Apr 1, steady from Feb 1"
    );
    assert_eq!(recall_as_of(&w, "agent-1", run, may1, 5).await, now_known);
    assert_eq!(
        w.believed_as_of(&ctx, may1, dt("2026-03-01T00:00:00Z"))
            .await
            .unwrap(),
        vec![steady.clone(), moved.clone()],
        "as recorded on Mar 1, moved held from Jan 1"
    );
    assert_eq!(
        w.believed_as_of(&ctx, may1, dt("2026-04-01T00:00:00Z"))
            .await
            .unwrap(),
        now_known,
        "as recorded on Apr 1, moved held from Apr 1"
    );
    fx.drop_db().await;
}

/// A belief's state and its currently believed windows (valid-from, valid-to).
type StateAndWindows = (String, Vec<(DateTime, Option<DateTime>)>);

/// Every belief's state and currently believed windows, by concept-id.
async fn states_and_current_windows(fx: &Fixture) -> BTreeMap<String, StateAndWindows> {
    let mut out: BTreeMap<String, StateAndWindows> = fx
        .raw_fetch(
            r#"match $b isa belief, has concept-id $id, has belief-state $s;
               fetch { "id": $id, "s": $s };"#,
        )
        .await
        .iter()
        .map(|d| {
            (
                d["id"].as_str().unwrap().to_string(),
                (d["s"].as_str().unwrap().to_string(), Vec::new()),
            )
        })
        .collect();
    for (id, (vf, vt, _, rt)) in all_validity_rows(fx).await {
        if rt.is_none() {
            out.get_mut(&id).expect("a row's belief").1.push((vf, vt));
        }
    }
    out
}

/// Checks every belief against the belief-state table: an asserted belief has a
/// currently believed row; a corrected or retracted one has none; one superseded by
/// a world change at `eff` (in `world_changes`) has current rows ending at or before
/// it. "contested" is never written.
async fn check_belief_states(fx: &Fixture, world_changes: &BTreeMap<String, DateTime>) {
    for (id, (state, windows)) in states_and_current_windows(fx).await {
        match state.as_str() {
            "asserted" => assert!(!windows.is_empty(), "asserted {id} has no current row"),
            "superseded" => match world_changes.get(&id) {
                Some(eff) => assert!(
                    windows
                        .iter()
                        .all(|(_, vt)| vt.is_some_and(|vt| vt <= *eff)),
                    "{id}, superseded at {eff}, still holds after it: {windows:?}"
                ),
                None => assert!(windows.is_empty(), "corrected {id}: {windows:?}"),
            },
            "retracted" => assert!(windows.is_empty(), "retracted {id}: {windows:?}"),
            other => panic!("{id} has state {other}"),
        }
    }
}

#[tokio::test]
async fn belief_state_tracks_intervals() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = "2026-01-01T00:00:00Z";
    let mut changes = BTreeMap::new();
    let mut ids = Vec::new();
    for text in ["changes", "corrected", "withdrawn", "disputed", "disputing"] {
        ids.push(assert_at(&w, "agent-1", jan1, text).await);
        check_belief_states(&fx, &changes).await;
    }
    let mar1 = dt("2026-03-01T00:00:00Z");
    w.supersede(
        &ctx_at("agent-1", mar1),
        ids[0].clone(),
        belief("changed", "agent-1", 0.8),
        "world change",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    changes.insert(ids[0].0.clone(), mar1);
    check_belief_states(&fx, &changes).await;
    w.supersede(
        &ctx_at("agent-1", dt(jan1)),
        ids[1].clone(),
        belief("correct", "agent-1", 0.8),
        "same instant",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    check_belief_states(&fx, &changes).await;
    w.retract(&ctx_at("agent-1", mar1), ids[2].clone(), None)
        .await
        .unwrap();
    check_belief_states(&fx, &changes).await;
    w.contest(&ctx_at("agent-1", mar1), &[ids[3].clone(), ids[4].clone()])
        .await
        .unwrap();
    check_belief_states(&fx, &changes).await;
    let states = states_and_current_windows(&fx).await;
    let state = |id: &MemId| states[&id.0].0.clone();
    assert_eq!(
        [&ids[0], &ids[1], &ids[2], &ids[3], &ids[4]].map(state),
        [
            "superseded",
            "superseded",
            "retracted",
            "asserted",
            "asserted"
        ],
        "contest leaves belief-state alone"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn index_membership_follows_current_intervals_not_state() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = "2026-01-01T00:00:00Z";
    let held = assert_at(&w, "agent-1", jan1, "held").await;
    let future = assert_at(&w, "agent-1", jan1, "future").await;
    rewrite_rows(
        &fx,
        &future,
        "2026-01-02T00:00:00",
        &[("2099-01-01T00:00:00", None)],
    )
    .await;
    let ended = assert_at(&w, "agent-1", jan1, "ended").await;
    rewrite_rows(
        &fx,
        &ended,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2026-02-01T00:00:00"))],
    )
    .await;
    let ends_later = assert_at(&w, "agent-1", jan1, "ends later").await;
    rewrite_rows(
        &fx,
        &ends_later,
        "2026-01-02T00:00:00",
        &[("2026-01-01T00:00:00", Some("2099-01-01T00:00:00"))],
    )
    .await;
    let labelled_superseded = assert_at(&w, "agent-1", jan1, "labelled superseded").await;
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           update $b has belief-state "superseded";"#,
        labelled_superseded.0
    ))
    .await;
    let closed = assert_at(&w, "agent-1", jan1, "closed but asserted").await;
    rewrite_rows(&fx, &closed, "2026-01-02T00:00:00", &[]).await;
    let retracted = assert_at(&w, "agent-1", jan1, "retracted").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        retracted,
        None,
    )
    .await
    .unwrap();
    let changed = assert_at(&w, "agent-1", jan1, "changed").await;
    let successor = w
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            changed,
            belief("successor", "agent-1", 0.8),
            "world change",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();

    let members: BTreeSet<MemId> = w
        .enumerate_current_state_embeddables()
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _, _)| MemId(id.0))
        .filter(|id| id.0.starts_with("mem/bel/"))
        .collect();
    assert_eq!(
        members,
        BTreeSet::from([held, future, ends_later, labelled_superseded, successor]),
        "a belief is indexed while a current interval has not ended"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_belief_with_several_current_intervals_is_enumerated_once_from_its_earliest_start() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let split = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "split").await;
    rewrite_rows(
        &fx,
        &split,
        "2026-01-02T00:00:00",
        &[
            ("2098-01-01T00:00:00", None),
            ("2026-01-01T00:00:00", Some("2098-01-01T00:00:00")),
        ],
    )
    .await;
    let starts: Vec<DateTime> = w
        .enumerate_current_state_embeddables()
        .await
        .unwrap()
        .into_iter()
        .filter(|(id, _, _)| id.0 == split.0)
        .map(|(_, _, meta)| meta.valid_from)
        .collect();
    assert_eq!(starts, vec![dt("2026-01-01T00:00:00Z")]);
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_blast_radius_counts_a_dependent_that_still_holds() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let jan1 = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));
    let root = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "root").await;
    let derive = |text: &'static str| {
        let (w, jan1, root) = (&w, &jan1, &root);
        async move {
            w.assert_belief(
                jan1,
                belief(text, "agent-1", 0.6),
                std::slice::from_ref(root),
                DerivationMethod::TypeJoin,
            )
            .await
            .unwrap()
        }
    };
    let changes_later = derive("changes in march").await;
    let corrected = derive("corrected").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
        changes_later.clone(),
        belief("changed in march", "agent-1", 0.6),
        "changes on mar 1",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    w.supersede(
        &jan1,
        corrected.clone(),
        belief("correct", "agent-1", 0.6),
        "wrong all along",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let radius = w
        .retract(&ctx_at("agent-1", dt("2026-02-01T00:00:00Z")), root, None)
        .await
        .unwrap();
    assert_eq!(
        radius,
        vec![changes_later],
        "a dependent superseded from Mar 1 still holds on Feb 1; a corrected one does not"
    );
    fx.drop_db().await;
}
