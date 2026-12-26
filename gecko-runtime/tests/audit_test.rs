//! The audit reads over a live TypeDB (`localhost:1729`): the timeline, the belief
//! diff and the anomaly queue, as another actor, on an empty memory, and with their
//! sealed cursors. Each test uses a throwaway database; the real
//! `gecko` database is never reached.

mod common;

use std::num::NonZeroUsize;

use chrono::{Duration, Utc};
use common::*;
use gecko_runtime::{
    AddedCause, AnomalyListOpts, AnomalyStatus, Database, DiffOpts, EndOpts, GeckoRuntime, Method,
    RemovedCause, TimelineEvent, TimelineOpts,
};

fn runtime_at(address: &str) -> GeckoRuntime {
    GeckoRuntime::new(config(None), conn(address))
}

/// A new belief by `alice`, for herself or for the `team`; its id.
async fn claim(db: &Database, text: &str, team: bool) -> String {
    let alice = person(db, "alice");
    if team {
        assert_team(&alice, text).await
    } else {
        assert(&alice, text, &[]).await
    }
}

/// `alice` replaces `old` from now on; the new belief's id.
async fn replace(db: &Database, old: &str) -> String {
    let successor = draft(&format!("after {old}"), &[], Some(Method::HumanAssertion));
    let ended = person(db, "alice")
        .end(EndOpts {
            effective_at: Some(Utc::now()),
            successor: Some(successor),
            ..end_opts(old)
        })
        .await
        .expect("end");
    ended.successor.expect("a successor")
}

fn subject(e: &TimelineEvent) -> String {
    match e {
        TimelineEvent::End { belief, .. } => belief.clone(),
        TimelineEvent::Withdrawal { edge_id, .. } => edge_id.clone(),
    }
}

fn page(limit: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(limit)
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_reads_answer_as_view_as() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_audit_viewas").await;
    let name = db.name().to_string();

    let moved = claim(&db, "the office is in Leeds", true).await;
    let wrong = claim(&db, "the build is green", true).await;
    let left = claim(&db, "the cache is warm", true).await;
    let right = claim(&db, "the cache is cold", true).await;
    let private = claim(&db, "alice's draft", false).await;
    let mine_a = claim(&db, "alice thinks yes", false).await;
    let mine_b = claim(&db, "alice thinks no", false).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let from = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let moved_to = replace(&db, &moved).await;
    let _private_to = replace(&db, &private).await;
    let alice = person(&db, "alice");
    let ending = end(&alice, &wrong).await.edge_id;
    let team_anomaly = contest(&alice, &left, &right).await.anomaly;
    let _private_anomaly = contest(&alice, &mine_a, &mine_b).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let to = Utc::now();

    let alice = as_actor(&db, "alice");
    let bob = as_actor(&db, "bob");

    // Timeline: alice sees both supersedes and the retract, bob only the team ones.
    let theirs = bob.memory_timeline(TimelineOpts::default()).await.unwrap();
    assert_eq!(theirs.actor, "bob");
    assert_eq!(theirs.database, name);
    let mut seen: Vec<String> = theirs.page.events.iter().map(subject).collect();
    seen.sort();
    let mut want = vec![moved.clone(), wrong.clone()];
    want.sort();
    assert_eq!(seen, want);
    assert!(!theirs.page.has_more);
    assert_eq!(theirs.page.next_cursor, None);
    let mine = alice
        .memory_timeline(TimelineOpts::default())
        .await
        .unwrap();
    assert_eq!(mine.page.events.len(), 3);

    // Diff: bob sees the team belief replaced, the team belief retracted, and the
    // team successor learned.
    let diff = bob
        .memory_diff(DiffOpts {
            from,
            to,
            as_of: None,
        })
        .await
        .unwrap();
    assert_eq!(diff.actor, "bob");
    let added: Vec<_> = diff
        .diff
        .added
        .iter()
        .map(|a| (a.row.id.clone(), a.cause))
        .collect();
    assert_eq!(added, vec![(moved_to.clone(), AddedCause::Learned)]);
    let mut removed: Vec<_> = diff
        .diff
        .removed
        .iter()
        .map(|r| (r.row.id.clone(), r.cause))
        .collect();
    removed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut want = vec![
        (moved.clone(), RemovedCause::Superseded),
        (wrong.clone(), RemovedCause::Retracted),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(removed, want);
    assert_eq!((diff.diff.added_total, diff.diff.removed_total), (1, 2));
    let mine = alice
        .memory_diff(DiffOpts {
            from,
            to,
            as_of: None,
        })
        .await
        .unwrap();
    assert_eq!((mine.diff.added_total, mine.diff.removed_total), (2, 3));

    // Equal times give an empty diff.
    let same = bob
        .memory_diff(DiffOpts {
            from: to,
            to,
            as_of: None,
        })
        .await
        .unwrap();
    assert!(same.diff.added.is_empty() && same.diff.removed.is_empty());
    assert!(!same.diff.truncated);

    // Anomalies: bob sees only the contest of two team beliefs.
    let queue = bob.anomaly_list(AnomalyListOpts::default()).await.unwrap();
    assert_eq!(queue.actor, "bob");
    assert_eq!(queue.page.anomalies.len(), 1);
    assert_eq!(queue.page.anomalies[0].id, team_anomaly);
    assert_eq!(queue.page.anomalies[0].status, AnomalyStatus::Active);
    let resolved = bob
        .anomaly_list(AnomalyListOpts {
            status: Some(AnomalyStatus::Resolved),
            ..AnomalyListOpts::default()
        })
        .await
        .unwrap();
    assert!(resolved.page.anomalies.is_empty());
    let before = bob
        .anomaly_list(AnomalyListOpts {
            known_at: Some(from),
            ..AnomalyListOpts::default()
        })
        .await
        .unwrap();
    assert!(before.page.anomalies.is_empty());
    let mine = alice
        .anomaly_list(AnomalyListOpts::default())
        .await
        .unwrap();
    assert_eq!(mine.page.anomalies.len(), 2);

    // A withdrawn ending keeps its event and gains one, and the belief is back.
    let writer = person(&db, "alice");
    for id in [&ending, &team_anomaly] {
        writer.withdraw(withdraw_opts(id)).await.unwrap();
    }
    let theirs = bob.memory_timeline(TimelineOpts::default()).await.unwrap();
    let events = &theirs.page.events;
    let withdrawn = |e: &&TimelineEvent| matches!(e, TimelineEvent::Withdrawal { .. });
    assert_eq!(
        (events.len(), events.iter().filter(withdrawn).count()),
        (4, 2)
    );
    assert!(events.iter().any(|e| subject(e) == wrong), "{events:?}");
    let diff = bob
        .memory_diff(DiffOpts {
            from: to,
            to: Utc::now() + Duration::seconds(1),
            as_of: None,
        })
        .await
        .unwrap()
        .diff;
    let added: Vec<_> = diff.added.iter().map(|a| (&a.row.id, a.cause)).collect();
    assert_eq!(added, vec![(&wrong, AddedCause::Restored)]);
    let dismissed = AnomalyListOpts {
        status: Some(AnomalyStatus::Dismissed),
        ..AnomalyListOpts::default()
    };
    let queue = bob.anomaly_list(dismissed).await.unwrap().page.anomalies;
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].id, team_anomaly);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_inputs_are_refused_before_io() {
    // Nothing listens here, so any input that reached the database would fail with
    // a connection error instead.
    let db = runtime_at("127.0.0.1:1").database("gecko_audit_unreachable");
    let forged = "00".repeat(40);
    for (opts, want) in [
        (
            TimelineOpts {
                limit: page(101),
                cursor: None,
            },
            "limit",
        ),
        (
            TimelineOpts {
                limit: None,
                cursor: Some(" ".into()),
            },
            "cursor",
        ),
        (
            TimelineOpts {
                limit: None,
                cursor: Some(forged.clone()),
            },
            "cursor",
        ),
    ] {
        assert_eq!(
            refused_field(db.memory_timeline(opts).await.unwrap_err()),
            want
        );
    }
    for (opts, want) in [
        (
            AnomalyListOpts {
                limit: page(101),
                ..AnomalyListOpts::default()
            },
            "limit",
        ),
        (
            AnomalyListOpts {
                cursor: Some(String::new()),
                ..AnomalyListOpts::default()
            },
            "cursor",
        ),
        (
            AnomalyListOpts {
                cursor: Some(forged.clone()),
                ..AnomalyListOpts::default()
            },
            "cursor",
        ),
    ] {
        assert_eq!(
            refused_field(db.anomaly_list(opts).await.unwrap_err()),
            want
        );
    }
    let now = Utc::now();
    let e = db
        .memory_diff(DiffOpts {
            from: now,
            to: now - Duration::seconds(1),
            as_of: None,
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("to must not be before from"), "{e}");
    assert_eq!(refused_field(e), "to");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_memory_gives_empty_results() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_audit_empty").await;
    let timeline = db.memory_timeline(TimelineOpts::default()).await.unwrap();
    assert!(timeline.page.events.is_empty());
    let now = Utc::now();
    let diff = db
        .memory_diff(DiffOpts {
            from: now - Duration::hours(1),
            to: now,
            as_of: None,
        })
        .await
        .unwrap();
    assert_eq!((diff.diff.added_total, diff.diff.removed_total), (0, 0));
    let anomalies = db.anomaly_list(AnomalyListOpts::default()).await.unwrap();
    assert!(anomalies.page.anomalies.is_empty());
}

/// A fresh database where `alice` ended three beliefs and contested three pairs, and the ids
/// of the beliefs and of the endings.
async fn three_of_each(prefix: &str) -> (Database, Cleanup, Vec<String>) {
    let (db, cleanup) = fresh(&runtime(None), prefix).await;
    let alice = person(&db, "alice");
    let mut ids = Vec::new();
    for i in 0..3 {
        let a = claim(&db, &format!("claim {i}"), false).await;
        let b = claim(&db, &format!("counter-claim {i}"), false).await;
        contest(&alice, &a, &b).await;
        let gone = claim(&db, &format!("mistake {i}"), false).await;
        let ending = end(&alice, &gone).await.edge_id;
        ids.extend([a, b, gone, ending]);
    }
    (as_actor(&db, "alice"), cleanup, ids)
}

#[tokio::test(flavor = "multi_thread")]
async fn timeline_pages_follow_sealed_cursors() {
    let (alice, _cleanup, ids) = three_of_each("gecko_audit_timeline_pages").await;
    let all = alice
        .memory_timeline(TimelineOpts::default())
        .await
        .unwrap();
    assert_eq!(all.page.events.len(), 3);
    let mut seen = Vec::new();
    let mut opts = TimelineOpts {
        limit: page(1),
        cursor: None,
    };
    loop {
        let got = alice.memory_timeline(opts.clone()).await.unwrap();
        assert!(got.page.events.len() <= 1);
        seen.extend(got.page.events);
        let Some(cursor) = got.page.next_cursor else {
            break;
        };
        assert!(
            cursor
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{cursor}"
        );
        for id in &ids {
            assert!(!cursor.contains(id.as_str()), "{cursor} names {id}");
        }
        opts.cursor = Some(cursor);
    }
    assert_eq!(seen, all.page.events);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timeline_cursor_is_refused_on_anomalies() {
    let (alice, _cleanup, _) = three_of_each("gecko_audit_cross_cursor").await;
    let cursor = alice
        .memory_timeline(TimelineOpts {
            limit: page(1),
            cursor: None,
        })
        .await
        .unwrap()
        .page
        .next_cursor
        .expect("a second page");
    let e = alice
        .anomaly_list(AnomalyListOpts {
            cursor: Some(cursor),
            ..AnomalyListOpts::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused_field(e), "cursor");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anomaly_cursor_is_bound_to_its_filters() {
    let (alice, _cleanup, ids) = three_of_each("gecko_audit_anomaly_cursor").await;
    let known_at = Some(Utc::now());
    let first = AnomalyListOpts {
        limit: page(1),
        known_at,
        ..AnomalyListOpts::default()
    };
    let got = alice.anomaly_list(first.clone()).await.unwrap();
    assert_eq!(got.page.anomalies.len(), 1);
    let cursor = got.page.next_cursor.expect("a second page");
    for id in &ids {
        assert!(!cursor.contains(id.as_str()), "{cursor} names {id}");
    }
    assert!(!cursor.contains(&got.page.anomalies[0].id), "{cursor}");
    let next = alice
        .anomaly_list(AnomalyListOpts {
            cursor: Some(cursor.clone()),
            ..first.clone()
        })
        .await
        .unwrap();
    assert_eq!(next.page.anomalies.len(), 1);
    assert_ne!(next.page.anomalies[0].id, got.page.anomalies[0].id);
    for changed in [
        AnomalyListOpts {
            status: Some(AnomalyStatus::Active),
            cursor: Some(cursor.clone()),
            ..first.clone()
        },
        AnomalyListOpts {
            known_at: None,
            cursor: Some(cursor.clone()),
            ..first.clone()
        },
        AnomalyListOpts {
            known_at: known_at.map(|t| t + Duration::nanoseconds(1)),
            cursor: Some(cursor.clone()),
            ..first.clone()
        },
    ] {
        assert_eq!(
            refused_field(alice.anomaly_list(changed).await.unwrap_err()),
            "cursor"
        );
    }
    let bob = as_actor(&alice, "bob");
    assert_eq!(
        refused_field(
            bob.anomaly_list(AnomalyListOpts {
                cursor: Some(cursor),
                ..first
            })
            .await
            .unwrap_err()
        ),
        "cursor"
    );
}
