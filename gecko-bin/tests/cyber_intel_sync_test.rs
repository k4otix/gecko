// A source's records, statements and mentions through the real sync: stored, replaced and
// removed with the source's concept, in the core's own order of writes.
//
// Gated on `cyber`: the extension's schema and types only exist when compiled in.
#![cfg(feature = "cyber")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use cyber_gecko::intel::write::{import_writes, removal_writes};
use cyber_gecko::intel::{Content, Marking, Record, Statement, When, empty_okf, to_okf};
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::db::router::DbError;
use gecko_engine::okf::parser::parse_bundle;
use gecko_engine::syncer::bundle::{SyncResult, sync_bundle};
use gecko_extension_api::GraphReader;
use serde_json::{Value, json};
use tokio::sync::Mutex;

#[path = "common/attack.rs"]
mod attack;
#[path = "common/belief.rs"]
mod belief;
mod common;
#[path = "common/intel.rs"]
mod intel;
#[path = "common/provenance.rs"]
mod provenance;
#[path = "common/stix_objects.rs"]
mod stix_objects;
use common::TestDb;
use intel::rows;

const REPORT: &str = "report--11111111-1111-4111-8111-111111111111";
const GROUP: &str = "intrusion-set--22222222-2222-4222-8222-222222222222";
const HASH: &str = "file--33333333-3333-4333-8333-333333333333";
const USES: &str = "relationship--44444444-4444-4444-8444-444444444444";
const RELATED: &str = "relationship--55555555-5555-4555-8555-555555555555";
const ODD_TITLE: &str = "He said \"Ünï\nкод\"";

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 3, day, 8, 30, 0).unwrap()
}

/// A report that names a group and an object the file does not hold, with every field that
/// can be stored on one record or another.
fn two() -> Content {
    let text = |s: &str| Some(s.to_string());
    let report = Record {
        kind: "report".into(),
        stix_id: text(REPORT),
        title: text(ODD_TITLE),
        description: text("What was seen."),
        author: text("Acme"),
        published: Some(at(1)),
        ..Record::default()
    };
    let group = Record {
        kind: "intrusion-set".into(),
        stix_id: text(GROUP),
        attack_id: text("G0016"),
        cve_id: text("CVE-2025-53770"),
        title: text("APT29"),
        other_names: ["Cozy Bear", "The Dukes"].map(String::from).into(),
        pattern: text("[file:name = 'x']"),
        valid_until: Some(at(2)),
        observable: Some(("domain", "example.org".into())),
        ..Record::default()
    };
    let hash = Record {
        kind: "file".into(),
        stub: true,
        stix_id: text(HASH),
        ..Record::default()
    };
    let uses = Statement {
        subject: GROUP.into(),
        object: HASH.into(),
        verb: "uses".into(),
        text: text("Dropped by the loader."),
        confidence: Some(70),
        start: Some(at(3)),
        stop: Some(at(4)),
    };
    let related = Statement {
        subject: GROUP.into(),
        object: GROUP.into(),
        verb: "related-to".into(),
        text: None,
        confidence: None,
        start: None,
        stop: None,
    };
    Content {
        records: [(REPORT, report), (GROUP, group), (HASH, hash)]
            .map(|(k, r)| (k.to_string(), r))
            .into(),
        statements: [(USES, uses), (RELATED, related)]
            .map(|(k, s)| (k.to_string(), s))
            .into(),
        mentions: [(REPORT.to_string(), GROUP.to_string())].into(),
        marking: Some(Marking::Amber),
        ..Content::default()
    }
}

/// What the database holds of [`two`] under the source `name`.
fn rows_of_two(name: &str) -> Vec<(String, Value)> {
    let k = |id: &str| format!("{name}:{id}");
    let source = format!("intel/{name}");
    let mut rows = vec![
        (
            format!("source {source}"),
            json!({ "concept-id": source, "body": "", "concept-type": "intel-source", "title": name, "tlp": "amber" }),
        ),
        (
            format!("record {}", k(REPORT)),
            json!({
                "record-key": k(REPORT), "stix-kind": "report", "stix-id": REPORT,
                "title": ODD_TITLE, "description": "What was seen.",
                "report-author": "Acme", "published": "2026-03-01T08:30:00.000000000",
            }),
        ),
        (
            format!("record {}", k(GROUP)),
            json!({
                "record-key": k(GROUP), "stix-kind": "intrusion-set", "stix-id": GROUP,
                "attack-id": "G0016", "cve-id": "CVE-2025-53770", "title": "APT29",
                "other-name": ["Cozy Bear", "The Dukes"],
                "stix-pattern": "[file:name = 'x']",
                "valid-until": "2026-03-02T08:30:00.000000000",
                "ioc-type": "domain", "ioc-value": "example.org",
            }),
        ),
        (
            format!("record {}", k(HASH)),
            json!({ "record-key": k(HASH), "stix-kind": "file", "stix-id": HASH, "stub": true }),
        ),
        (
            format!("statement {} | {} | {source}", k(GROUP), k(HASH)),
            json!({
                "record-key": k(USES), "stix-id": USES, "stix-verb": "uses",
                "statement-text": "Dropped by the loader.", "stix-confidence": 70,
                "stated-from": "2026-03-03T08:30:00.000000000",
                "stated-until": "2026-03-04T08:30:00.000000000",
            }),
        ),
        (
            format!("statement {} | {} | {source}", k(GROUP), k(GROUP)),
            json!({ "record-key": k(RELATED), "stix-id": RELATED, "stix-verb": "related-to" }),
        ),
        (format!("mention {} | {}", k(REPORT), k(GROUP)), json!({})),
    ];
    for id in [REPORT, GROUP, HASH] {
        rows.push((format!("content {source} | {}", k(id)), json!({})));
    }
    rows.sort_by_key(|(key, has)| (key.clone(), has.to_string()));
    rows
}

/// One vulnerability, and nothing said of it.
fn one(marking: Marking) -> Content {
    let record = Record {
        kind: "vulnerability".into(),
        title: Some("CVE-2025-53770".into()),
        ..Record::default()
    };
    Content {
        records: BTreeMap::from([("galaxy:x:one".to_string(), record)]),
        marking: Some(marking),
        ..Content::default()
    }
}

fn rows_of_one(name: &str, tlp: &str) -> Vec<(String, Value)> {
    let (source, key) = (format!("intel/{name}"), format!("{name}:galaxy:x:one"));
    vec![
        (format!("content {source} | {key}"), json!({})),
        (
            format!("record {key}"),
            json!({ "record-key": key, "stix-kind": "vulnerability", "title": "CVE-2025-53770" }),
        ),
        (
            format!("source {source}"),
            json!({ "concept-id": source, "body": "", "concept-type": "intel-source", "title": name, "tlp": tlp }),
        ),
    ]
}

const FLOW: &str = "attack-flow--66666666-6666-4666-8666-666666666666";
const ACTION: &str = "attack-action--77777777-7777-4777-8777-777777777777";
const CONDITION: &str = "attack-condition--88888888-8888-4888-8888-888888888888";

/// A flow of an action and a condition that leads back to it both ways, with every field and
/// every kind of arrow.
fn flow() -> Content {
    let record = |id: &str| Record {
        kind: id.split_once("--").unwrap().0.into(),
        stix_id: Some(id.into()),
        ..Record::default()
    };
    let flow = Record {
        scope: Some("campaign".into()),
        ..record(FLOW)
    };
    let action = Record {
        tactic: Some("TA0001".into()),
        step_confidence: Some(70),
        began: Some(at(1)),
        ended: Some(at(2)),
        ..record(ACTION)
    };
    Content {
        records: [
            (FLOW, flow),
            (ACTION, action),
            (CONDITION, record(CONDITION)),
        ]
        .map(|(k, r)| (k.to_string(), r))
        .into(),
        next: [
            (FLOW, ACTION, When::Start),
            (ACTION, ACTION, When::Then),
            (ACTION, CONDITION, When::Then),
            (CONDITION, ACTION, When::True),
            (CONDITION, ACTION, When::False),
        ]
        .map(|(a, b, when)| (a.to_string(), b.to_string(), when))
        .into(),
        ..Content::default()
    }
}

fn graph(db: &TestDb) -> Arc<dyn GraphReader> {
    Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(db.router()))))
}

async fn try_import(
    db: &TestDb,
    name: &str,
    content: &Content,
    now: DateTime<Utc>,
) -> Result<SyncResult, DbError> {
    let mut manifest = to_okf(name, content, "the-file", now);
    manifest.bundle_path = format!("/files/{name}.json");
    sync_bundle(
        &mut db.router(),
        &manifest,
        &import_writes(name, content),
        gecko_ledger::TIER_ROOTS,
    )
    .await
}

async fn import(db: &TestDb, name: &str, content: &Content, day: u32) {
    try_import(db, name, content, at(day))
        .await
        .unwrap_or_else(|e| panic!("import {name}: {e:?}"));
}

async fn remove(db: &TestDb, name: &str) -> SyncResult {
    sync_bundle(
        &mut db.router(),
        &empty_okf(name),
        &removal_writes(name),
        gecko_ledger::TIER_ROOTS,
    )
    .await
    .unwrap_or_else(|e| panic!("remove {name}: {e:?}"))
}

/// Each bundle's path, by its name.
async fn bundles(graph: &Arc<dyn GraphReader>) -> BTreeMap<String, Value> {
    let query = "match $b isa bundle, has bundle-name $n; \
                 fetch { \"name\": $n, \"path\": $b.bundle-path };";
    let rows = graph.read(query, &[], &[]).await.expect("the bundles");
    rows.iter()
        .map(|r| (r["name"].as_str().unwrap().to_string(), r["path"].clone()))
        .collect()
}

/// The source's `timestamp` and `retired-at`.
async fn times(graph: &Arc<dyn GraphReader>, name: &str) -> Value {
    let rows = graph
        .read(
            "given $id: string; match $s isa intel-source, has concept-id $c; $c == $id; \
             fetch { \"imported\": $s.timestamp, \"retired\": $s.retired-at };",
            &["id".into()],
            &[format!("intel/{name}").into()],
        )
        .await
        .expect("the source");
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0].clone()
}

async fn database() -> (TestDb, Arc<dyn GraphReader>) {
    let db = TestDb::new("intel_sync");
    attack::sync_fixture(&db).await;
    let graph = graph(&db);
    (db, graph)
}

/// catches: an arrow or a field of a step not written, or two arrows between one pair of
/// steps stored as one.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_reads_back_as_written() {
    let (db, graph) = database().await;
    import(&db, "acme", &flow(), 1).await;
    let k = |id: &str| format!("acme:{id}");
    let mut want = vec![
        (
            "source intel/acme".to_string(),
            json!({ "concept-id": "intel/acme", "body": "", "concept-type": "intel-source", "title": "acme" }),
        ),
        (
            format!("record {}", k(FLOW)),
            json!({ "record-key": k(FLOW), "stix-kind": "attack-flow", "stix-id": FLOW, "flow-scope": "campaign" }),
        ),
        (
            format!("record {}", k(ACTION)),
            json!({
                "record-key": k(ACTION), "stix-kind": "attack-action", "stix-id": ACTION,
                "step-tactic": "TA0001", "step-confidence": 70,
                "step-began": "2026-03-01T08:30:00.000000000",
                "step-ended": "2026-03-02T08:30:00.000000000",
            }),
        ),
        (
            format!("record {}", k(CONDITION)),
            json!({ "record-key": k(CONDITION), "stix-kind": "attack-condition", "stix-id": CONDITION }),
        ),
    ];
    for id in [FLOW, ACTION, CONDITION] {
        want.push((format!("content intel/acme | {}", k(id)), json!({})));
    }
    for (before, after, when) in [
        (FLOW, ACTION, "start"),
        (ACTION, ACTION, "then"),
        (ACTION, CONDITION, "then"),
        (CONDITION, ACTION, "true"),
        (CONDITION, ACTION, "false"),
    ] {
        let key = format!("next {} | {}", k(before), k(after));
        want.push((key, json!({ "next-when": when })));
    }
    want.sort_by_key(|(key, has)| (key.clone(), has.to_string()));
    assert_eq!(rows(graph.as_ref()).await, want);
}

/// catches: an arrow left without its ends, after which every import fails at its commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_flow_leaves_no_arrow() {
    let (db, graph) = database().await;
    import(&db, "acme", &flow(), 1).await;
    let loaded = rows(graph.as_ref()).await;
    import(&db, "acme", &flow(), 2).await;
    assert_eq!(rows(graph.as_ref()).await, loaded, "loaded again");
    remove(&db, "acme").await;
    assert_eq!(rows(graph.as_ref()).await, []);
}

/// catches: a field not written, or written to the wrong attribute.
#[tokio::test]
async fn an_import_reads_back_as_written() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));
}

/// catches: records doubled, or a key refused because the old one is still there.
#[tokio::test]
async fn the_same_import_twice_gives_the_same_rows() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    import(&db, "a", &two(), 10).await;
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));
}

/// catches: old statements left behind; a stale marking.
#[tokio::test]
async fn a_second_import_replaces_the_first() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    import(&db, "a", &one(Marking::Clear), 11).await;
    assert_rows(&rows(&*graph).await, &rows_of_one("a", "clear"));
    // The same file, read again with another outcome.
    import(&db, "a", &one(Marking::Red), 12).await;
    assert_rows(&rows(&*graph).await, &rows_of_one("a", "red"));
    assert_eq!(
        times(&graph, "a").await["imported"],
        "2026-03-12T08:30:00.000000000"
    );
}

/// catches: a sweep that takes too much or too little; an empty bundle left in `status`.
#[tokio::test]
async fn a_removed_source_leaves_the_other_alone() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    import(&db, "b", &two(), 10).await;
    let removed = remove(&db, "a").await;
    assert_eq!(removed.concepts_deleted, 1);
    assert_rows(&rows(&*graph).await, &rows_of_two("b"));
    let names: BTreeSet<String> = bundles(&graph).await.into_keys().collect();
    assert!(
        !names.contains("intel/a") && names.contains("intel/b"),
        "{names:?}"
    );
}

/// catches: text kept after removal; a source that cannot come back.
#[tokio::test]
async fn a_source_a_belief_refers_to_is_retired_and_comes_back() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));
    belief::claim_with_belief(&mut db.router(), "mem/bel/intel", "intel/a").await;

    let removed = remove(&db, "a").await;
    assert_eq!((removed.concepts_retired, removed.concepts_deleted), (1, 0));
    let left = rows(&*graph).await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].0, "source intel/a");
    for gone in ["title", "tlp"] {
        assert!(left[0].1.get(gone).is_none(), "{gone}: {left:?}");
    }
    assert!(times(&graph, "a").await["retired"].is_string());
    let path = &bundles(&graph).await["intel/a"];
    assert!(path.is_null() || path == "", "{path}");

    import(&db, "a", &two(), 11).await;
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));
    assert!(times(&graph, "a").await["retired"].is_null());
}

/// catches: a statement dropped in silence when its end matches nothing.
#[tokio::test]
async fn a_refused_import_leaves_the_earlier_one() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    let mut broken = one(Marking::Red);
    let mut statement = two().statements[USES].clone();
    statement.object = "nobody".into();
    statement.subject = "galaxy:x:one".into();
    broken.statements.insert(USES.into(), statement);

    let err = try_import(&db, "a", &broken, at(11)).await.unwrap_err();
    assert!(err.to_string().contains("expected 1 row(s)"), "{err}");
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));
}

/// catches: a sweep limited to the source being imported.
#[tokio::test]
async fn records_left_by_a_takeover_are_swept_by_the_next_import() {
    let (db, graph) = database().await;
    import(&db, "a", &two(), 10).await;
    assert_rows(&rows(&*graph).await, &rows_of_two("a"));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bundle.json"), r#"{ "name": "intel/a" }"#).unwrap();
    std::fs::write(
        dir.path().join("note.md"),
        "---\ntype: Note\ntitle: N\n---\n\nText.\n",
    )
    .unwrap();
    let documents = parse_bundle(dir.path()).expect("the documents parse");
    sync_bundle(&mut db.router(), &documents, &[], gecko_ledger::TIER_ROOTS)
        .await
        .expect("the documents take the name");

    import(&db, "b", &one(Marking::Green), 11).await;
    assert_rows(&rows(&*graph).await, &rows_of_one("b", "green"));
}

/// Compares row by row, so that a failure shows the first that differs.
fn assert_rows(got: &[(String, Value)], want: &[(String, Value)]) {
    for (g, w) in got.iter().zip(want) {
        assert_eq!(g, w);
    }
    let keys = |rows: &[(String, Value)]| rows.iter().map(|r| r.0.clone()).collect::<Vec<_>>();
    assert_eq!(keys(got), keys(want));
}
