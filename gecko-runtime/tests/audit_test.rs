//! The audit reads over a live TypeDB (`localhost:1729`): the timeline, the belief
//! diff and the anomaly queue, as another actor, on databases whose schema predates
//! them, and with their sealed cursors. Each test uses a throwaway database; the real
//! `gecko` database is never reached.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::run_graph_writes;
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    ActorName, AddedCause, AnomalyListOpts, AnomalyStatus, ConnectionOpts, ContestOpts, Database,
    DerivationMethod, DeriveOpts, DiffOpts, GeckoConfig, GeckoRuntime, ProvenanceSource,
    RemovedCause, RetractOpts, RuntimeError, SupersedeMode, SupersedeOpts, TimelineEvent,
    TimelineOpts,
};

const LIVE: &str = "127.0.0.1:1729";
const PRE_BITEMPORAL_NOTE: &str = "the memory schema predates belief-validity intervals; \
     run schema-init or a sync to migrate it";

fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

fn shared() -> Arc<SharedConnection> {
    Arc::new(SharedConnection::new(DbConfig {
        address: LIVE.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }))
}

struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let _ = shared().router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

fn runtime_at(address: &str) -> GeckoRuntime {
    GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(address.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

fn as_actor(db: &Database, actor: &str) -> Database {
    db.with_actor(ActorName::try_from(actor.to_string()).unwrap())
}

/// A database holding `parts` of schema and nothing else.
async fn raw_db(prefix: &str, parts: &[&str]) -> (String, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let mut router = shared().router(&name);
    for part in parts {
        router.apply_schema(part).await.expect("schema part");
    }
    (name, cleanup)
}

/// Makes belief `id` visible to the team.
async fn share(db: &str, id: &str) {
    let tql = "given $id: string;
               match $b isa belief, has concept-id == $id;
                     $o isa ownership, links (owned: $b);
               update $o has visibility \"team\";";
    let mut router = shared().router(db);
    let tx = router.begin_write().await.expect("write tx");
    run_graph_writes(
        &tx,
        &[GraphWrite::single(
            tql,
            vec!["id".into()],
            vec![GraphValue::String(id.to_string())],
        )],
    )
    .await
    .unwrap_or_else(|e| panic!("sharing {id} failed: {e}"));
    tx.commit().await.expect("commit");
}

fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
}

/// A new private belief by `alice`; its id.
async fn derive(db: &Database, text: &str) -> String {
    as_actor(db, "alice")
        .mem_session()
        .derive(DeriveOpts {
            text: text.into(),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: tool("derive"),
        })
        .await
        .expect("derive")
        .id
}

/// `alice` replaces `old` with a private belief; the new belief's id.
async fn supersede(db: &Database, old: &str) -> String {
    as_actor(db, "alice")
        .mem_session()
        .supersede(SupersedeOpts {
            old: old.into(),
            text: format!("after {old}"),
            reason: Some("changed".into()),
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::WorldChange,
            entrenchment: None,
            source: tool("supersede"),
        })
        .await
        .expect("supersede")
        .id
}

async fn retract(db: &Database, id: &str) {
    as_actor(db, "alice")
        .mem_session()
        .retract(RetractOpts {
            id: id.into(),
            reason: Some("wrong".into()),
            max_entrenchment: None,
            source: tool("retract"),
        })
        .await
        .expect("retract");
}

/// `alice` contests `a` and `b`; the anomaly's id.
async fn contest(db: &Database, a: &str, b: &str) -> String {
    as_actor(db, "alice")
        .mem_session()
        .contest(ContestOpts {
            claims: vec![a.into(), b.into()],
            source: tool("contest"),
        })
        .await
        .expect("contest")
        .anomaly
}

fn field(e: RuntimeError) -> String {
    match e {
        RuntimeError::InvalidInput { field, .. } => field,
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

fn subject(e: &TimelineEvent) -> String {
    e.key().belief
}

fn page(limit: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(limit)
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_reads_answer_as_view_as() {
    let name = unique("gecko_audit_viewas");
    let _cleanup = Cleanup(name.clone());
    let db = runtime_at(LIVE).database(&name);
    db.schema_init(None).await.expect("schema");

    let moved = derive(&db, "the office is in Leeds").await;
    let wrong = derive(&db, "the build is green").await;
    let left = derive(&db, "the cache is warm").await;
    let right = derive(&db, "the cache is cold").await;
    let private = derive(&db, "alice's draft").await;
    let mine_a = derive(&db, "alice thinks yes").await;
    let mine_b = derive(&db, "alice thinks no").await;
    for id in [&moved, &wrong, &left, &right] {
        share(&name, id).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let from = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let moved_to = supersede(&db, &moved).await;
    share(&name, &moved_to).await;
    let _private_to = supersede(&db, &private).await;
    retract(&db, &wrong).await;
    let team_anomaly = contest(&db, &left, &right).await;
    let _private_anomaly = contest(&db, &mine_a, &mine_b).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let to = Utc::now();

    let alice = as_actor(&db, "alice");
    let bob = as_actor(&db, "bob");

    // Timeline: alice sees both supersedes and the retract, bob only the team ones.
    let theirs = bob.memory_timeline(TimelineOpts::default()).await.unwrap();
    assert_eq!(theirs.actor, "bob");
    assert_eq!(theirs.database, name);
    assert_eq!(theirs.note, None);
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
    assert_eq!(diff.note, None);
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
    assert_eq!(queue.note, None);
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
        assert_eq!(field(db.memory_timeline(opts).await.unwrap_err()), want);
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
        assert_eq!(field(db.anomaly_list(opts).await.unwrap_err()), want);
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
    assert_eq!(field(e), "to");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_memory_schema_gives_empty_results() {
    let (name, _cleanup) = raw_db("gecko_audit_core_only", &[CORE_SCHEMA]).await;
    let db = runtime_at(LIVE).database(&name);
    let timeline = db.memory_timeline(TimelineOpts::default()).await.unwrap();
    assert!(timeline.page.events.is_empty());
    assert_eq!(timeline.note, None);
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
    assert_eq!(diff.note, None);
    let anomalies = db.anomaly_list(AnomalyListOpts::default()).await.unwrap();
    assert!(anomalies.page.anomalies.is_empty());
    assert_eq!(anomalies.note, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_bitemporal_schema_gives_the_note() {
    let (name, _cleanup) = raw_db(
        "gecko_audit_pre_bt",
        &[
            CORE_SCHEMA,
            include_str!("fixtures/mem_types_pre_bitemporal.tql"),
            include_str!("fixtures/mem_functions_pre_bitemporal.tql"),
        ],
    )
    .await;
    let db = runtime_at(LIVE).database(&name);
    let timeline = db.memory_timeline(TimelineOpts::default()).await.unwrap();
    assert!(timeline.page.events.is_empty());
    assert_eq!(timeline.note.as_deref(), Some(PRE_BITEMPORAL_NOTE));
    let now = Utc::now();
    let diff = db
        .memory_diff(DiffOpts {
            from: now - Duration::hours(1),
            to: now,
            as_of: None,
        })
        .await
        .unwrap();
    assert!(diff.diff.added.is_empty() && diff.diff.removed.is_empty());
    assert_eq!(diff.note.as_deref(), Some(PRE_BITEMPORAL_NOTE));
    let anomalies = db.anomaly_list(AnomalyListOpts::default()).await.unwrap();
    assert!(anomalies.page.anomalies.is_empty());
    assert_eq!(anomalies.note.as_deref(), Some(PRE_BITEMPORAL_NOTE));
}

/// A fresh database where `alice` retracted three beliefs and contested three pairs.
async fn three_of_each(name: &str) -> (Database, Vec<String>) {
    let db = runtime_at(LIVE).database(name);
    db.schema_init(None).await.expect("schema");
    let mut ids = Vec::new();
    for i in 0..3 {
        let a = derive(&db, &format!("claim {i}")).await;
        let b = derive(&db, &format!("counter-claim {i}")).await;
        contest(&db, &a, &b).await;
        let gone = derive(&db, &format!("mistake {i}")).await;
        retract(&db, &gone).await;
        ids.extend([a, b, gone]);
    }
    (as_actor(&db, "alice"), ids)
}

#[tokio::test(flavor = "multi_thread")]
async fn timeline_pages_follow_sealed_cursors() {
    let name = unique("gecko_audit_timeline_pages");
    let _cleanup = Cleanup(name.clone());
    let (alice, ids) = three_of_each(&name).await;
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
    let name = unique("gecko_audit_cross_cursor");
    let _cleanup = Cleanup(name.clone());
    let (alice, _) = three_of_each(&name).await;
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
    assert_eq!(field(e), "cursor");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anomaly_cursor_is_bound_to_its_filters() {
    let name = unique("gecko_audit_anomaly_cursor");
    let _cleanup = Cleanup(name.clone());
    let (alice, ids) = three_of_each(&name).await;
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
            field(alice.anomaly_list(changed).await.unwrap_err()),
            "cursor"
        );
    }
    let bob = as_actor(&alice, "bob");
    assert_eq!(
        field(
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
