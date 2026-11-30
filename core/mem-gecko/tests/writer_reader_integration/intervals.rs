//! The `belief-validity` interval rows that asserts, world changes, corrections and retracts write.

use std::collections::BTreeMap;

use gecko_engine::db::surface::{
    BeliefTierFingerprint, BeliefTierMeasure, belief_tier_fingerprint, belief_tier_surface,
};
use gecko_extension_api::{DateTime, EpistemicReader, EpistemicWriter, MemId, SupersedeMode};

use super::support::{
    Fixture, ValidityRow, all_validity_rows, assert_at, belief, belief_ids, closed_at, ctx_at, dt,
    graph_dt, late_world_change, rests_on_edges, retractions_of, tql_dt, validity_rows,
};

// ── Bitemporal intervals: `belief-validity` rows ─────────────────────────────

/// The concept-ids `believed-as-of(vt, tt)` returns, sorted.
async fn believed_as_of_ids(fx: &Fixture, vt: DateTime, tt: DateTime) -> Vec<String> {
    belief_ids(
        fx,
        &format!(
            "match let $b in believed-as-of({}, {});",
            tql_dt(vt),
            tql_dt(tt)
        ),
    )
    .await
}

/// The concept-ids of the beliefs for which `held-as-of(b, vt, tt)` is true, sorted.
async fn held_as_of_ids(fx: &Fixture, vt: DateTime, tt: DateTime) -> Vec<String> {
    belief_ids(
        fx,
        &format!(
            "match $b isa belief; true == held-as-of($b, {}, {});",
            tql_dt(vt),
            tql_dt(tt)
        ),
    )
    .await
}

/// Whether `holds-at(id, vt)` is true.
async fn holds_at(fx: &Fixture, id: &MemId, vt: DateTime) -> bool {
    belief_ids(
        fx,
        &format!(
            r#"match $b isa belief, has concept-id "{}"; true == holds-at($b, {});"#,
            id.0,
            tql_dt(vt)
        ),
    )
    .await
    .contains(&id.0)
}

#[tokio::test]
async fn assert_writes_one_open_interval_from_occurred_at_recorded_at_the_stamp() {
    let fx = Fixture::new().await;
    let stamp = dt("2026-03-08T07:30:00Z");
    let w = fx.writer_stamping_at(stamp).await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "host x is internal").await;
    assert_eq!(
        validity_rows(&fx, &b).await,
        vec![(dt("2026-01-01T00:00:00Z"), None, stamp, None)],
        "one open interval from occurred_at, recorded from the stamp"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_late_world_change_keeps_the_as_of_record() {
    let fx = Fixture::new().await;
    let (b1, b2, ep) = late_world_change(&fx).await;
    let (jan1, feb15, mar15) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-02-15T00:00:00Z"),
        dt("2026-03-15T00:00:00Z"),
    );

    assert_eq!(
        validity_rows(&fx, &b1).await,
        vec![
            (jan1, None, jan1, Some(mar15)),
            (jan1, Some(feb15), mar15, None),
        ],
        "B1: r1 closed on system time at the stamp, r2 ending at the effective time"
    );
    assert_eq!(
        validity_rows(&fx, &b2).await,
        vec![(feb15, None, mar15, None)],
        "B2: r3 from the effective time, recorded from the stamp"
    );

    let (feb10, feb25) = (dt("2026-02-10T00:00:00Z"), dt("2026-02-25T00:00:00Z"));
    assert_eq!(
        believed_as_of_ids(&fx, feb25, feb25).await,
        vec![b1.0.clone()],
        "as recorded on Feb 25, B1 held on Feb 25"
    );
    assert_eq!(
        believed_as_of_ids(&fx, feb25, dt("2026-03-16T00:00:00Z")).await,
        vec![b2.0.clone()],
        "as recorded after Mar 15, B2 held on Feb 25"
    );
    assert!(holds_at(&fx, &b1, feb10).await, "B1 holds on Feb 10 (r2)");
    assert!(
        !holds_at(&fx, &b1, feb25).await,
        "B1 no longer holds on Feb 25"
    );
    assert!(holds_at(&fx, &b2, feb25).await, "B2 holds on Feb 25 (r3)");
    assert!(
        !holds_at(&fx, &b2, feb10).await,
        "B2 does not hold on Feb 10"
    );

    let sources = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 derivation (derived: $b, source: $s); $s has concept-id $sid;
               fetch {{ "s": $sid }};"#,
            b1.0
        ))
        .await;
    assert_eq!(
        sources.len(),
        1,
        "B1's derivation still links B1: {sources:?}"
    );
    assert_eq!(sources[0]["s"], ep.0.as_str());
    let owners = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 ownership (owned: $b, owner: $ag); $ag has agent-id $aid;
               fetch {{ "aid": $aid }};"#,
            b1.0
        ))
        .await;
    assert_eq!(owners.len(), 1, "B1's ownership still links B1: {owners:?}");
    assert_eq!(owners[0]["aid"], "agent-1");
    fx.drop_db().await;
}

#[tokio::test]
async fn believed_as_of_agrees_with_held_as_of() {
    let fx = Fixture::new().await;
    late_world_change(&fx).await;
    let worlds = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-02-14T23:59:59Z",
        "2026-02-15T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-15T00:00:00Z",
    ];
    let systems = [
        "2025-12-31T23:59:59Z",
        "2026-01-01T00:00:00Z",
        "2026-02-25T00:00:00Z",
        "2026-03-14T23:59:59Z",
        "2026-03-15T00:00:00Z",
        "2026-03-16T00:00:00Z",
    ];
    let mut nonempty = 0;
    for vt in worlds {
        for tt in systems {
            let (vt, tt) = (dt(vt), dt(tt));
            let scan = believed_as_of_ids(&fx, vt, tt).await;
            assert_eq!(
                scan,
                held_as_of_ids(&fx, vt, tt).await,
                "believed-as-of({vt}, {tt}) is the beliefs held-as-of then"
            );
            nonempty += usize::from(!scan.is_empty());
        }
    }
    assert!(nonempty > 0, "some points hold a belief");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_world_change_never_rewrites_a_committed_valid_to() {
    let fx = Fixture::new().await;
    let (_, b2, _) = late_world_change(&fx).await;
    let windows = |rows: &[(String, ValidityRow)]| {
        rows.iter()
            .map(|(id, (vf, vt, rf, _))| (id.clone(), *vf, *vt, *rf))
            .collect::<Vec<_>>()
    };
    let before = all_validity_rows(&fx).await;
    assert!(
        before.iter().any(|(_, (_, vt, _, _))| vt.is_some()),
        "a committed valid-to exists before the second change: {before:?}"
    );
    fx.writer_stamping_at(dt("2026-05-01T00:00:00Z"))
        .await
        .supersede(
            &ctx_at("agent-1", dt("2026-04-01T00:00:00Z")),
            b2,
            belief("host x is decommissioned", "agent-1", 0.8),
            "retired apr 1",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let after = all_validity_rows(&fx).await;
    let after_windows = windows(&after);
    for row in windows(&before) {
        assert!(
            after_windows.contains(&row),
            "the committed row {row:?} keeps its window; after: {after:?}"
        );
    }
    assert!(after.len() > before.len(), "the change appended rows");
    fx.drop_db().await;
}

/// The belief-tier fingerprint of the fixture's database.
async fn fingerprint(fx: &Fixture) -> BeliefTierFingerprint {
    let mut router = fx.shared.lock().await;
    let tx = router.begin_read().await.expect("read tx");
    let surface = belief_tier_surface(&tx, mem_gecko::BELIEF_TIER_ROOT)
        .await
        .expect("belief-tier surface");
    belief_tier_fingerprint(&tx, &surface)
        .await
        .expect("belief-tier fingerprint")
}

/// A world change whose effective time is the old belief's start is a correction: the
/// old interval is closed on system time and no truncated row is written.
#[tokio::test]
async fn a_same_instant_world_change_is_applied_as_a_correction() {
    let fx = Fixture::new().await;
    let t = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:05Z")).await;
    let b1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first take").await;
    let before = fingerprint(&fx).await;
    let b2 = w
        .supersede(
            &ctx_at("agent-1", t),
            b1.clone(),
            belief("second take", "agent-1", 0.8),
            "same run",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let after = fingerprint(&fx).await;

    let rows = validity_rows(&fx, &b1).await;
    assert_eq!(rows.len(), 1, "no truncated row: {rows:?}");
    let (vf, vt, rf, rt) = rows[0];
    assert_eq!((vf, vt), (t, None), "the committed window is untouched");
    let closed = rt.expect("the old interval is closed on system time");
    assert!(closed > rf, "{rows:?}");
    assert_eq!(
        validity_rows(&fx, &b2).await,
        vec![(t, None, closed, None)],
        "the successor's interval is recorded from the closing stamp"
    );

    let changes: BTreeMap<(String, BeliefTierMeasure), i64> = before
        .changes_to(&after)
        .into_iter()
        .map(|c| ((c.label.clone(), c.measure), c.delta()))
        .collect();
    let of = |label: &str, measure| changes.get(&(label.to_string(), measure)).copied();
    assert_eq!(
        (
            of("belief-validity", BeliefTierMeasure::Instances),
            of("belief-validity", BeliefTierMeasure::Attributes),
            of("belief-validity", BeliefTierMeasure::Links),
        ),
        (Some(1), Some(3), Some(1)),
        "one row for the successor and one recorded-to on the old row: {changes:?}"
    );
    assert_eq!(
        of("belief", BeliefTierMeasure::Instances),
        Some(1),
        "{changes:?}"
    );
    assert_eq!(
        of("supersession", BeliefTierMeasure::Instances),
        Some(1),
        "{changes:?}"
    );
    let b2_attributes = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has $a; fetch {{ "k": "x" }};"#,
            b2.0
        ))
        .await
        .len() as i64;
    assert_eq!(
        of("belief", BeliefTierMeasure::Attributes),
        Some(b2_attributes),
        "the old belief gains or loses no attribute: {changes:?}"
    );
    assert_eq!(of("retraction", BeliefTierMeasure::Instances), None);

    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    for at in [t, dt("2026-02-01T00:00:00Z")] {
        assert_eq!(w.believed_at(&ctx, at).await.unwrap(), vec![b2.clone()]);
    }
    assert_eq!(
        w.believed_as_of(&ctx, t, rf).await.unwrap(),
        vec![b1.clone()],
        "as recorded before the correction, the old belief held"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retract_closes_every_open_interval() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "flaky claim").await;
    // A second current interval, later in world time.
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
           insert belief-validity (subject: $b), has valid-from 2026-06-01T00:00:00,
                  has recorded-from 2026-01-02T00:00:00;"#,
        b.0
    ))
    .await;
    let stamp = dt("2026-03-01T00:00:00Z");
    fx.writer_stamping_at(stamp)
        .await
        .retract(&ctx_at("agent-1", stamp), b.clone(), Some("never true"))
        .await
        .unwrap();
    let rows = validity_rows(&fx, &b).await;
    assert_eq!(rows.len(), 2, "no row is added: {rows:?}");
    for (_, _, _, rt) in &rows {
        assert_eq!(*rt, Some(stamp), "every open interval is closed: {rows:?}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn edges_and_intervals_share_the_write_stamp() {
    let fx = Fixture::new().await;
    let w = fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await;
    let b1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "b1").await;
    let c1 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "c1").await;
    let c2 = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "c2").await;

    let mar15 = dt("2026-03-15T00:00:00Z");
    let b2 = fx
        .writer_stamping_at(mar15)
        .await
        .supersede(
            &ctx_at("agent-1", dt("2026-02-15T00:00:00Z")),
            b1.clone(),
            belief("b2", "agent-1", 0.8),
            "changed",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
    let superseded = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $s isa supersession, links (superseded: $b), has created-at $ca;
               fetch {{ "ca": $ca }};"#,
            b1.0
        ))
        .await;
    assert_eq!(superseded.len(), 1, "{superseded:?}");
    assert_eq!(closed_at(&fx, &b1).await, vec![mar15]);
    assert_eq!(graph_dt(&superseded[0]["ca"]), mar15, "supersession");

    let apr1 = dt("2026-04-01T00:00:00Z");
    fx.writer_stamping_at(apr1)
        .await
        .retract(
            &ctx_at("agent-1", dt("2026-03-20T00:00:00Z")),
            c1.clone(),
            None,
        )
        .await
        .unwrap();
    let retracted = retractions_of(&fx, &c1).await;
    assert_eq!(retracted.len(), 1, "{retracted:?}");
    assert_eq!(closed_at(&fx, &c1).await, vec![apr1]);
    assert_eq!(graph_dt(&retracted[0]["ca"]), apr1, "retraction");

    let may1 = dt("2026-05-01T00:00:00Z");
    fx.writer_stamping_at(may1)
        .await
        .contest(
            &ctx_at("agent-1", dt("2026-04-20T00:00:00Z")),
            &[b2.clone(), c2.clone()],
        )
        .await
        .unwrap();
    let contested = fx
        .raw_fetch(r#"match $c isa contradiction, has created-at $ca; fetch { "ca": $ca };"#)
        .await;
    assert_eq!(contested.len(), 1, "{contested:?}");
    assert_eq!(graph_dt(&contested[0]["ca"]), may1, "contradiction");

    let jun1 = dt("2026-06-01T00:00:00Z");
    fx.writer_stamping_at(jun1)
        .await
        .rests_on(
            &ctx_at("agent-1", dt("2026-05-20T00:00:00Z")),
            c2.clone(),
            std::slice::from_ref(&b2),
        )
        .await
        .unwrap();
    let rests = rests_on_edges(&fx, &c2).await;
    assert_eq!(rests.len(), 1, "{rests:?}");
    assert_eq!(graph_dt(&rests[0]["ca"]), jun1, "rests-on");
    fx.drop_db().await;
}
