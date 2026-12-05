//! The audit timeline: supersedes and retracts newest first, each supersede's effect
//! read from the superseded belief's intervals, visibility, and keyset paging.

use std::num::NonZeroUsize;

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, DateTime, EpistemicWriter, MemId, RunContext, SupersedeMode, Visibility,
};
use mem_gecko::reads::{
    self, ReadScope, SupersedeEffect, TimelineEvent, TimelineKey, TimelinePage, TimelineQuery,
};

use super::reads_runs::{NOW, assert_in};
use super::support::{Fixture, belief_vis, ctx_at, dt, rewrite_rows};

const JAN1: &str = "2026-01-01T00:00:00Z";

/// One timeline page as `actor`.
async fn timeline_as(fx: &Fixture, actor: &str, q: &TimelineQuery) -> TimelinePage {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::timeline(&scope, q).await.unwrap()
}

fn first_page(limit: usize) -> TimelineQuery {
    TimelineQuery {
        limit: NonZeroUsize::new(limit).unwrap(),
        after: None,
    }
}

/// Asserts a team belief owned by `owner`, written at `at`.
async fn assert_team(fx: &Fixture, owner: &str, at: &str, text: &str) -> MemId {
    let w = fx.writer_stamping_at(dt(at)).await;
    assert_in(&w, &ctx_at(owner, dt(at)), text, owner, Visibility::Team).await
}

/// Supersedes `old` as `actor`, stamped at `stamp`, effective at `effective`; returns
/// the successor and the run context the supersede ran in.
async fn supersede_at(
    fx: &Fixture,
    actor: &str,
    stamp: &str,
    effective: &str,
    old: &MemId,
    vis: Visibility,
    mode: SupersedeMode,
) -> (MemId, RunContext) {
    let ctx = ctx_at(actor, dt(effective));
    let new = fx
        .writer_stamping_at(dt(stamp))
        .await
        .supersede(
            &ctx,
            old.clone(),
            belief_vis("successor", actor, 0.8, vis),
            "changed",
            mode,
        )
        .await
        .expect("supersede commits")
        .id;
    (new, ctx)
}

/// Retracts `id` as `actor`, stamped at `stamp`; returns the run context.
async fn retract_at(fx: &Fixture, actor: &str, stamp: &str, id: &MemId) -> RunContext {
    let ctx = ctx_at(actor, dt(stamp));
    fx.writer_stamping_at(dt(stamp))
        .await
        .retract(&ctx, id.clone(), Some("withdrawn"))
        .await
        .expect("retract commits");
    ctx
}

fn effect_of(e: &TimelineEvent) -> &SupersedeEffect {
    match e {
        TimelineEvent::Supersede { effect, .. } => effect,
        other => panic!("expected a supersede, got {other:?}"),
    }
}

#[tokio::test]
async fn events_come_newest_first_with_both_kinds() {
    let fx = Fixture::new().await;
    let a = assert_team(&fx, "alice", JAN1, "a").await;
    let b = assert_team(&fx, "alice", JAN1, "b").await;
    let _c = assert_team(&fx, "alice", JAN1, "c").await;
    let (a2, sup) = supersede_at(
        &fx,
        "alice",
        "2026-03-15T00:00:00Z",
        "2026-02-15T00:00:00Z",
        &a,
        Visibility::Team,
        SupersedeMode::WorldChange,
    )
    .await;
    let ret = retract_at(&fx, "alice", "2026-04-01T00:00:00Z", &b).await;

    let page = timeline_as(&fx, "alice", &first_page(25)).await;
    assert_eq!(
        page.events,
        vec![
            TimelineEvent::Retract {
                created_at: dt("2026-04-01T00:00:00Z"),
                belief: b.0.clone(),
                retractor: "alice".into(),
                reason: Some("withdrawn".into()),
                run_id: ret.run_id.to_string(),
            },
            TimelineEvent::Supersede {
                created_at: dt("2026-03-15T00:00:00Z"),
                superseded: a.0.clone(),
                superseding: a2.0.clone(),
                effect: SupersedeEffect::WorldChange {
                    effective_at: Some(dt("2026-02-15T00:00:00Z")),
                },
                reason: Some("changed".into()),
                run_id: Some(sup.run_id.to_string()),
            },
        ]
    );
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_correction_and_a_start_aligned_world_change_are_classified() {
    let fx = Fixture::new().await;
    let x = assert_team(&fx, "alice", JAN1, "x").await;
    supersede_at(
        &fx,
        "alice",
        "2026-03-01T00:00:00Z",
        "2026-03-01T00:00:00Z",
        &x,
        Visibility::Team,
        SupersedeMode::Correction,
    )
    .await;

    let y = assert_team(&fx, "alice", JAN1, "y").await;
    rewrite_rows(
        &fx,
        &y,
        "2026-01-10T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            ("2026-02-10T00:00:00", None),
        ],
    )
    .await;
    supersede_at(
        &fx,
        "alice",
        "2026-03-02T00:00:00Z",
        "2026-02-10T00:00:00Z",
        &y,
        Visibility::Team,
        SupersedeMode::WorldChange,
    )
    .await;

    let page = timeline_as(&fx, "alice", &first_page(25)).await;
    assert_eq!(page.events.len(), 2, "{:?}", page.events);
    assert_eq!(
        effect_of(&page.events[0]),
        &SupersedeEffect::WorldChange {
            effective_at: Some(dt("2026-02-10T00:00:00Z"))
        }
    );
    assert_eq!(effect_of(&page.events[1]), &SupersedeEffect::Correction);
    fx.drop_db().await;
}

#[tokio::test]
async fn legacy_supersede_shapes_are_classified() {
    let fx = Fixture::new().await;
    fx.raw_seed(
        r#"insert
          $oa isa belief, has concept-id "mem/bel/legacy-a-old", has belief-state "superseded";
          belief-validity (subject: $oa), has valid-from 2026-01-01T00:00:00,
              has recorded-from 2026-01-01T00:00:00;
          $na isa belief, has concept-id "mem/bel/legacy-a-new", has belief-state "asserted";
          supersession (superseded: $oa, superseding: $na),
              has created-at 2026-03-01T00:00:00;
          $ob isa belief, has concept-id "mem/bel/legacy-b-old", has belief-state "superseded";
          belief-validity (subject: $ob), has valid-from 2026-01-01T00:00:00,
              has recorded-from 2026-01-01T00:00:00, has recorded-to 2026-01-01T00:00:00;
          $nb isa belief, has concept-id "mem/bel/legacy-b-new", has belief-state "asserted";
          supersession (superseded: $ob, superseding: $nb),
              has created-at 2026-03-02T00:00:00;"#,
    )
    .await;

    let page = timeline_as(&fx, "seed-agent", &first_page(25)).await;
    assert_eq!(page.events.len(), 2, "{:?}", page.events);
    assert_eq!(
        page.events[0],
        TimelineEvent::Supersede {
            created_at: dt("2026-03-02T00:00:00Z"),
            superseded: "mem/bel/legacy-b-old".into(),
            superseding: "mem/bel/legacy-b-new".into(),
            effect: SupersedeEffect::Correction,
            reason: None,
            run_id: Some("seed-run".into()),
        }
    );
    assert_eq!(
        effect_of(&page.events[1]),
        &SupersedeEffect::WorldChange { effective_at: None }
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_with_a_private_successor_is_hidden() {
    let fx = Fixture::new().await;
    let t = assert_team(&fx, "alice", JAN1, "team fact").await;
    supersede_at(
        &fx,
        "alice",
        "2026-03-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        &t,
        Visibility::Private,
        SupersedeMode::WorldChange,
    )
    .await;

    let bob = timeline_as(&fx, "bob", &first_page(25)).await;
    assert!(bob.events.is_empty(), "{:?}", bob.events);
    let alice = timeline_as(&fx, "alice", &first_page(25)).await;
    assert_eq!(alice.events.len(), 1, "{:?}", alice.events);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_of_a_private_belief_is_hidden() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("alice", dt(JAN1));
    let private = assert_in(
        &fx.writer_stamping_at(dt(JAN1)).await,
        &ctx,
        "private fact",
        "alice",
        Visibility::Private,
    )
    .await;
    supersede_at(
        &fx,
        "alice",
        "2026-03-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        &private,
        Visibility::Team,
        SupersedeMode::WorldChange,
    )
    .await;

    let bob = timeline_as(&fx, "bob", &first_page(25)).await;
    assert!(bob.events.is_empty(), "{:?}", bob.events);
    let alice = timeline_as(&fx, "alice", &first_page(25)).await;
    assert_eq!(alice.events.len(), 1, "{:?}", alice.events);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_sees_a_team_retraction() {
    let fx = Fixture::new().await;
    let t = assert_team(&fx, "alice", JAN1, "team fact").await;
    let ctx = retract_at(&fx, "alice", "2026-03-01T00:00:00Z", &t).await;

    let page = timeline_as(&fx, "nobody", &first_page(25)).await;
    assert_eq!(
        page.events,
        vec![TimelineEvent::Retract {
            created_at: dt("2026-03-01T00:00:00Z"),
            belief: t.0.clone(),
            retractor: "alice".into(),
            reason: Some("withdrawn".into()),
            run_id: ctx.run_id.to_string(),
        }]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn equal_stamps_page_without_drop_or_duplicate() {
    let fx = Fixture::new().await;
    fx.raw_seed(
        r#"insert
          $ag isa agent, has agent-id "agent-r";
          $run isa doc-run, has run-id "run-r";
          $o isa belief, has concept-id "mem/bel/eq-s", has belief-state "superseded";
          $n isa belief, has concept-id "mem/bel/eq-n", has belief-state "asserted";
          supersession (superseded: $o, superseding: $n),
              has created-at 2026-03-01T00:00:00.123456789;
          $r1 isa belief, has concept-id "mem/bel/eq-r1", has belief-state "retracted";
          retraction (retracted: $r1, retractor: $ag, run: $run),
              has created-at 2026-03-01T00:00:00.123456789;
          $r2 isa belief, has concept-id "mem/bel/eq-r2", has belief-state "retracted";
          retraction (retracted: $r2, retractor: $ag, run: $run),
              has created-at 2026-03-01T00:00:00.123456789;
          $r0 isa belief, has concept-id "mem/bel/eq-r9", has belief-state "retracted";
          retraction (retracted: $r0, retractor: $ag, run: $run),
              has created-at 2026-02-28T23:59:59;"#,
    )
    .await;

    let mut q = first_page(1);
    let mut seen: Vec<TimelineKey> = Vec::new();
    let mut last_more = true;
    for _ in 0..4 {
        let page = timeline_as(&fx, "seed-agent", &q).await;
        assert_eq!(page.events.len(), 1, "{:?}", page.events);
        seen.push(page.events[0].key());
        last_more = page.has_more;
        q.after = page
            .next_cursor
            .as_deref()
            .map(|c| TimelineKey::decode(c).expect("the cursor decodes"));
    }
    assert!(!last_more);
    let at: DateTime = dt("2026-03-01T00:00:00.123456789Z");
    let bids: Vec<(DateTime, &str)> = seen
        .iter()
        .map(|k| (k.created_at, k.belief.as_str()))
        .collect();
    assert_eq!(
        bids,
        vec![
            (at, "mem/bel/eq-s"),
            (at, "mem/bel/eq-r2"),
            (at, "mem/bel/eq-r1"),
            (dt("2026-02-28T23:59:59Z"), "mem/bel/eq-r9"),
        ]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersede_names_its_successors_run() {
    let fx = Fixture::new().await;
    let t = assert_team(&fx, "alice", JAN1, "fact").await;
    let (_, ctx) = supersede_at(
        &fx,
        "alice",
        "2026-03-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        &t,
        Visibility::Team,
        SupersedeMode::WorldChange,
    )
    .await;
    let page = timeline_as(&fx, "alice", &first_page(25)).await;
    match &page.events[..] {
        [TimelineEvent::Supersede { run_id, .. }] => {
            assert_eq!(run_id.as_deref(), Some(ctx.run_id.to_string().as_str()))
        }
        other => panic!("expected one supersede, got {other:?}"),
    }
    fx.drop_db().await;
}

#[test]
fn a_key_round_trips_through_its_encoding() {
    let key = TimelineKey {
        created_at: dt("2026-03-01T00:00:00.123456789Z"),
        kind: reads::EventKind::Retract,
        belief: "mem/bel/with|bars,and\"quotes".into(),
    };
    assert_eq!(TimelineKey::decode(&key.encode()), Some(key));
    assert_eq!(TimelineKey::decode("not a key"), None);
}
