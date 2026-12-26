//! `anomaly_list` (SPEC 5.7).

use std::num::NonZeroUsize;

use gecko_extension_api::{ActorId, EpistemicError, GraphSnapshots};
use gecko_ledger::reads::{
    self, AnomalyPage, AnomalyQuery, AnomalyRow, AnomalyStatus, MAX_PAGE, ReadScope,
};
use serde_json::{json, to_value};

use crate::common::extension::{GROUPED, registry};
use crate::common::seed::{By, Row};
use crate::common::{Db, RUN_TIME, at, with_ledger};
use crate::views::{History, READER, write};

const FILED: &str = "2026-02-01T00:00:00Z";
const ENDED: &str = "2026-02-10T00:00:00Z";
const DISMISSED: &str = "2026-02-20T00:00:00Z";
const SOON: &str = "2026-03-20T00:00:00Z";

async fn try_page(
    db: &Db,
    status: Option<AnomalyStatus>,
    known_at: Option<&str>,
    limit: usize,
    cursor: Option<String>,
) -> Result<AnomalyPage, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(READER);
    let query = AnomalyQuery {
        status,
        known_at: known_at.map(at),
        limit: NonZeroUsize::new(limit).unwrap(),
        cursor,
    };
    reads::anomaly_list(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), &query).await
}

async fn whole(db: &Db, status: Option<AnomalyStatus>, known_at: Option<&str>) -> Vec<AnomalyRow> {
    let page = try_page(db, status, known_at, MAX_PAGE, None)
        .await
        .expect("a page");
    assert_eq!((page.has_more, page.next_cursor), (false, None));
    page.anomalies
}

/// Files the contradiction `anomaly` of `claims`; its edge is `x-` and the anomaly.
fn file(h: &mut History, anomaly: &'static str, claims: &'static [&'static str]) {
    h.rows.push(Row::Contradiction {
        edge: format!("x-{anomaly}").leak(),
        by: By::default().created(at(FILED)),
        anomaly,
        claims,
    });
}

/// catches: a status that counts a hidden claim, one that does not hold, or an edge withdrawn
/// or written after the time asked of; an anomaly shown for one visible claim, or withheld
/// for what a hidden claim carries; a claim out of the queue's scope shown; a blast size that
/// counts a belief twice, a hidden one or one that is over, or that is given for the past; a
/// filter that disagrees with the rows; a page that skips or repeats one.
#[tokio::test]
async fn the_queue_shows_each_anomaly_with_its_status() {
    use AnomalyStatus::{Active, Dismissed, Resolved};
    with_ledger(async |db| {
        db.define(GROUPED.schema).await;
        let ledger = db.ledger().with_belief_edges(registry(&[&GROUPED]));
        ledger.init().await.expect("store the scopes");
        let mut h = History::default();
        h.beliefs(&["a", "b", "ended", "scheduled", "gauged", "marked"]);
        h.windowed("closed", "2026-01-01T00:00:00Z", Some(ENDED));
        h.private("hidden", "stranger");
        h.private("hidden-gauged", "stranger");
        file(&mut h, "k01-active", &["a", "b"]);
        file(&mut h, "k02-ended", &["a", "ended"]);
        file(&mut h, "k03-dismissed", &["a", "b"]);
        file(&mut h, "k04-one-seen", &["a", "hidden"]);
        file(&mut h, "k05-two-seen", &["b", "a", "hidden"]);
        file(&mut h, "k06-hidden-holds", &["a", "ended", "hidden"]);
        file(&mut h, "k07-out-of-scope", &["a", "gauged"]);
        file(
            &mut h,
            "k08-hidden-out-of-scope",
            &["a", "b", "hidden-gauged"],
        );
        file(&mut h, "k09-other-edge", &["b", "marked"]);
        file(&mut h, "k10-scheduled", &["b", "scheduled"]);
        file(&mut h, "k11-closed", &["b", "closed"]);
        file(&mut h, "k12-ended-dismissed", &["b", "ended"]);
        let stamped = |created| By::default().created(at(created));
        h.ending(stamped(ENDED), "ended", None, None, false);
        h.ending(stamped(ENDED), "scheduled", None, Some(SOON), false);
        for edge in ["x-k03-dismissed", "x-k12-ended-dismissed"] {
            h.withdraw_by(stamped(DISMISSED), edge);
        }
        // `on-both` depends on `a` and `b`; the others on `a` or `ended` alone.
        h.beliefs(&["on-a", "on-both", "on-ended"]);
        h.private("hidden-on-a", "stranger");
        h.windowed("over-on-a", "2026-01-01T00:00:00Z", Some(ENDED));
        h.cites("on-a", &["a"]);
        h.cites("on-both", &["a", "b"]);
        h.cites("on-ended", &["ended"]);
        h.cites("hidden-on-a", &["a"]);
        h.cites("over-on-a", &["a"]);
        db.seed(&h.rows).await;
        for (belief, relation) in [
            ("gauged", "gauge"),
            ("hidden-gauged", "gauge"),
            ("marked", "mark"),
        ] {
            let query = format!(
                "match $b isa belief, has concept-id \"{belief}\"; insert {relation} (claim: $b);"
            );
            write(db, &query).await;
        }

        let visible = [
            "k12-ended-dismissed",
            "k11-closed",
            "k10-scheduled",
            "k09-other-edge",
            "k08-hidden-out-of-scope",
            "k06-hidden-holds",
            "k05-two-seen",
            "k03-dismissed",
            "k02-ended",
            "k01-active",
        ];
        let before_the_end = [Active; 10];
        let ended = [
            Resolved, Resolved, Active, Active, Active, Resolved, Active, Active, Resolved, Active,
        ];
        let dismissed = [
            Dismissed, Resolved, Active, Active, Active, Resolved, Active, Dismissed, Resolved,
            Active,
        ];
        let cases: [(Option<&str>, &[AnomalyStatus]); 6] = [
            (None, &dismissed),
            (Some("2026-01-31T23:59:59Z"), &[]),
            (Some(FILED), &before_the_end),
            (Some(ENDED), &ended),
            (Some(DISMISSED), &dismissed),
            (Some(RUN_TIME), &dismissed),
        ];
        for (known_at, statuses) in cases {
            let rows = whole(db, None, known_at).await;
            let shown: Vec<_> = rows.iter().map(|r| (r.id.as_str(), r.status)).collect();
            let expected: Vec<_> = visible.into_iter().zip(statuses.iter().copied()).collect();
            assert_eq!(shown, expected, "{known_at:?}");
            let sized = rows
                .iter()
                .all(|r| r.blast_radius_size.is_some() == known_at.is_none());
            assert!(sized, "{known_at:?}");
            for status in [Active, Resolved, Dismissed] {
                let mut kept = rows.clone();
                kept.retain(|row| row.status == status);
                let filtered = whole(db, Some(status), known_at).await;
                assert_eq!(filtered, kept, "{status:?} at {known_at:?}");
            }
        }

        let rows = whole(db, None, None).await;
        let named = |id: &str| rows.iter().find(|row| row.id == id).unwrap();
        for (id, claims, size) in [
            ("k01-active", ["a", "b"].as_slice(), 2),
            ("k05-two-seen", &["a", "b"], 2),
            ("k06-hidden-holds", &["a", "ended"], 3),
            ("k10-scheduled", &["b", "scheduled"], 1),
        ] {
            let row = named(id);
            let listed: Vec<&str> = row.claims.iter().map(|c| c.id.as_str()).collect();
            assert_eq!(
                (listed.as_slice(), row.blast_radius_size),
                (claims, Some(size)),
                "{id}"
            );
        }

        for limit in 1..=visible.len() {
            let mut paged = Vec::new();
            let mut cursor = None;
            loop {
                let page = try_page(db, None, None, limit, cursor).await.unwrap();
                assert!(page.anomalies.len() == limit || !page.has_more);
                assert_eq!(page.has_more, page.next_cursor.is_some());
                for anomaly in &page.anomalies {
                    assert!(!paged.contains(anomaly), "shown twice: {anomaly:?}");
                }
                paged.extend(page.anomalies);
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(paged, rows, "{limit} a page");
        }

        let mut row = to_value(named("k01-active")).unwrap();
        let claims = row.as_object_mut().unwrap().remove("claims").unwrap();
        assert_eq!(
            row,
            json!({
                "id": "k01-active", "edge_id": "x-k01-active", "status": "active",
                "condition": null, "created_at": FILED, "run_id": "seed-seeder-human",
                "blast_radius_size": 2,
            })
        );
        assert_eq!(
            (&claims[0]["text"], &claims[0]["contested"]),
            (&json!("a"), &json!(true))
        );
        let past = to_value(&whole(db, None, Some(ENDED)).await[0]).unwrap();
        assert_eq!(past.get("blast_radius_size"), None);

        let refused = try_page(db, None, None, MAX_PAGE + 1, None).await;
        assert!(
            matches!(&refused, Err(EpistemicError::InvalidInput(m)) if m.starts_with("limit:")),
            "{refused:?}"
        );
    })
    .await;
}
