//! The run reads over a live TypeDB (`localhost:1729`): the run list and a run's
//! page, as another actor, and on databases whose schema predates them. Each test
//! uses a throwaway database; the real `gecko` database is never reached.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::run_graph_writes;
use gecko_extension_api::GraphWrite;
use gecko_runtime::{
    ActorName, ConnectionOpts, Database, DerivationMethod, DeriveOpts, ErrorEnvelope, GeckoConfig,
    GeckoRuntime, ProvenanceSource, RunListOpts, RuntimeError,
};

const LIVE: &str = "127.0.0.1:1729";
const RUN_FACTS_NOTE: &str = "this database's memory schema predates run facts; \
     run `gecko schema-init` or a sync to record and filter them";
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

async fn derive_as(db: &Database, actor: &str, text: &str) -> String {
    as_actor(db, actor)
        .mem_session()
        .derive(DeriveOpts {
            text: text.into(),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: ProvenanceSource::Tool {
                name: "derive".into(),
            },
        })
        .await
        .expect("derive")
        .run_id
}

/// The envelope with `id` replaced, so envelopes for different ids compare.
fn shape(envelope: ErrorEnvelope, id: &str) -> String {
    serde_json::to_string(&envelope)
        .unwrap()
        .replace(id, "<id>")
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

async fn raw_write(db: &str, tql: &str) {
    let mut router = shared().router(db);
    let tx = router.begin_write().await.expect("write tx");
    run_graph_writes(&tx, &[GraphWrite::single(tql, vec![], vec![])])
        .await
        .unwrap_or_else(|e| panic!("raw write failed: {e}\n{tql}"));
    tx.commit().await.expect("commit");
}

fn some_ulid() -> String {
    gecko_extension_api::RunId::new().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn run_list_and_detail_answer_as_view_as() {
    let name = unique("gecko_runs_viewas");
    let _cleanup = Cleanup(name.clone());
    let db = runtime_at(LIVE).database(&name);
    db.schema_init(None).await.expect("schema");
    let run = derive_as(&db, "alice", "alice's view").await;

    let alice = as_actor(&db, "alice");
    let listed = alice.run_list(RunListOpts::default()).await.unwrap();
    assert_eq!(listed.actor, "alice");
    assert_eq!(listed.note, None);
    assert_eq!(listed.page.runs.len(), 1);
    assert_eq!(listed.page.runs[0].facts.run_id, run);
    assert_eq!(listed.page.runs[0].facts.tools, vec!["derive".to_string()]);
    let detail = alice.run_detail(&run).await.unwrap();
    assert_eq!(detail.run.beliefs.items.len(), 1);
    assert_eq!(detail.database, name);

    let bob = as_actor(&db, "bob");
    assert!(
        bob.run_list(RunListOpts::default())
            .await
            .unwrap()
            .page
            .runs
            .is_empty()
    );
    assert!(matches!(
        bob.run_detail(&run).await.unwrap_err(),
        RuntimeError::NotFound { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_run_errors_like_a_missing_one() {
    let name = unique("gecko_runs_hidden");
    let _cleanup = Cleanup(name.clone());
    let db = runtime_at(LIVE).database(&name);
    db.schema_init(None).await.expect("schema");
    let hidden = derive_as(&db, "alice", "private").await;
    let missing = some_ulid();
    let bob = as_actor(&db, "bob");
    let a = shape(
        bob.run_detail(&hidden).await.unwrap_err().to_envelope(),
        &hidden,
    );
    let b = shape(
        bob.run_detail(&missing).await.unwrap_err().to_envelope(),
        &missing,
    );
    assert_eq!(a, b);
    assert!(a.contains("run `<id>` not found"), "{a}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_run_facts_schema_reads_with_the_note() {
    let (name, _cleanup) = raw_db(
        "gecko_runs_pre_facts",
        &[
            CORE_SCHEMA,
            include_str!("fixtures/mem_types_pre_run_facts.tql"),
            include_str!("fixtures/mem_functions_pre_run_facts.tql"),
        ],
    )
    .await;
    let run = some_ulid();
    raw_write(
        &name,
        &format!(
            "insert $run isa doc-run, has run-id \"{run}\";
                    $ag isa agent, has agent-id \"alice\";
                    $b isa belief, has concept-id \"mem/bel/old\", has title \"old\",
                      has belief-state \"asserted\", has salience 0.5,
                      has base-activation 1.0, has last-access 2026-01-01T00:00:00;
                    belief-validity (subject: $b), has valid-from 2026-01-01T00:00:00,
                      has recorded-from 2026-01-01T00:00:00;
                    source-link (memory: $b, origin: $run), has origin-kind \"manual\";
                    ownership (owned: $b, owner: $ag), has visibility \"team\";"
        ),
    )
    .await;
    let db = runtime_at(LIVE).database(&name);
    let listed = db.run_list(RunListOpts::default()).await.unwrap();
    assert_eq!(listed.note.as_deref(), Some(RUN_FACTS_NOTE));
    assert_eq!(listed.page.runs.len(), 1);
    let row = &listed.page.runs[0];
    assert_eq!(
        (row.facts.actor.as_deref(), row.facts.kind.as_deref()),
        (None, None)
    );
    assert_eq!(row.counts.beliefs, 1);
    let filtered = db
        .run_list(RunListOpts {
            actor: Some(ActorName::try_from("alice".to_string()).unwrap()),
            ..RunListOpts::default()
        })
        .await
        .unwrap();
    assert!(filtered.page.runs.is_empty());
    assert_eq!(filtered.note.as_deref(), Some(RUN_FACTS_NOTE));
    let detail = db.run_detail(&run).await.unwrap();
    assert_eq!(detail.note.as_deref(), Some(RUN_FACTS_NOTE));
    assert_eq!(detail.run.beliefs.items[0].row.id, "mem/bel/old");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_bitemporal_schema_gives_the_note_and_not_found() {
    let (name, _cleanup) = raw_db(
        "gecko_runs_pre_bt",
        &[
            CORE_SCHEMA,
            include_str!("fixtures/mem_types_pre_bitemporal.tql"),
            include_str!("fixtures/mem_functions_pre_bitemporal.tql"),
        ],
    )
    .await;
    let db = runtime_at(LIVE).database(&name);
    let listed = db.run_list(RunListOpts::default()).await.unwrap();
    assert!(listed.page.runs.is_empty());
    assert_eq!(listed.note.as_deref(), Some(PRE_BITEMPORAL_NOTE));
    let a = some_ulid();
    let b = some_ulid();
    let ea = db.run_detail(&a).await.unwrap_err();
    assert!(matches!(ea, RuntimeError::NotFound { .. }));
    assert!(ea.to_string().contains("schema-init"), "{ea}");
    assert_eq!(
        shape(ea.to_envelope(), &a),
        shape(db.run_detail(&b).await.unwrap_err().to_envelope(), &b)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_memory_schema_gives_an_empty_page() {
    let (name, _cleanup) = raw_db("gecko_runs_core_only", &[CORE_SCHEMA]).await;
    let db = runtime_at(LIVE).database(&name);
    let listed = db.run_list(RunListOpts::default()).await.unwrap();
    assert!(listed.page.runs.is_empty());
    assert_eq!(listed.note, None);
    assert!(matches!(
        db.run_detail(&some_ulid()).await.unwrap_err(),
        RuntimeError::NotFound { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_inputs_are_refused_before_io() {
    // Nothing listens here, so any input that reached the database would fail with
    // a connection error instead.
    let db = runtime_at("127.0.0.1:1").database("gecko_runs_unreachable");
    let field = |e: RuntimeError| match e {
        RuntimeError::InvalidInput { field, .. } => field,
        other => panic!("expected InvalidInput, got {other:?}"),
    };
    let list = |opts: RunListOpts| {
        let db = db.clone();
        async move { field(db.run_list(opts).await.unwrap_err()) }
    };
    assert_eq!(
        list(RunListOpts {
            kind: Some(" ".into()),
            ..RunListOpts::default()
        })
        .await,
        "kind"
    );
    assert_eq!(
        list(RunListOpts {
            concept_id: Some(String::new()),
            ..RunListOpts::default()
        })
        .await,
        "concept_id"
    );
    assert_eq!(
        list(RunListOpts {
            cursor: Some(" ".into()),
            ..RunListOpts::default()
        })
        .await,
        "cursor"
    );
    assert_eq!(
        list(RunListOpts {
            cursor: Some("01J00000000000000000000000".into()),
            ..RunListOpts::default()
        })
        .await,
        "cursor",
        "a forged cursor is refused before the database is reached"
    );
    assert_eq!(
        list(RunListOpts {
            limit: std::num::NonZeroUsize::new(101),
            ..RunListOpts::default()
        })
        .await,
        "limit"
    );
    for bad in [String::new(), "a/b".to_string(), "x".repeat(257)] {
        assert_eq!(
            field(db.run_detail(&bad).await.unwrap_err()),
            "run_id",
            "{bad:?}"
        );
    }
}

/// Three private runs by `alice` on a fresh database; the database handle.
async fn three_runs(rt: &GeckoRuntime, name: &str) -> (Database, Vec<String>) {
    let db = rt.database(name);
    db.schema_init(None).await.expect("schema");
    let mut runs = Vec::new();
    for i in 0..3 {
        runs.push(derive_as(&db, "alice", &format!("view {i}")).await);
    }
    (db, runs)
}

fn first_page() -> RunListOpts {
    RunListOpts {
        limit: std::num::NonZeroUsize::new(1),
        ..RunListOpts::default()
    }
}

fn refused_cursor(e: RuntimeError) {
    match e {
        RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "cursor"),
        other => panic!("expected an invalid cursor, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cursors_page_and_name_no_run() {
    let name = unique("gecko_runs_cursor");
    let _cleanup = Cleanup(name.clone());
    let (db, runs) = three_runs(&runtime_at(LIVE), &name).await;
    let alice = as_actor(&db, "alice");
    let mut seen = Vec::new();
    let mut opts = first_page();
    loop {
        let page = alice.run_list(opts.clone()).await.unwrap();
        seen.extend(page.page.runs.iter().map(|r| r.facts.run_id.clone()));
        let Some(cursor) = page.page.next_cursor else {
            break;
        };
        for run in &runs {
            assert!(!cursor.contains(run.as_str()), "{cursor} names {run}");
        }
        assert!(
            gecko_extension_api::RunId::from_string(&cursor).is_err(),
            "{cursor}"
        );
        opts.cursor = Some(cursor);
    }
    let mut want = runs.clone();
    want.sort();
    want.reverse();
    assert_eq!(seen, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_or_raw_cursor_is_refused() {
    let name = unique("gecko_runs_cursor_tamper");
    let _cleanup = Cleanup(name.clone());
    let (db, runs) = three_runs(&runtime_at(LIVE), &name).await;
    let alice = as_actor(&db, "alice");
    let cursor = alice
        .run_list(first_page())
        .await
        .unwrap()
        .page
        .next_cursor
        .unwrap();
    let mut tampered = cursor.clone().into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
    for bad in [
        String::from_utf8(tampered).unwrap(),
        runs[0].clone(),
        "zz".into(),
    ] {
        refused_cursor(
            alice
                .run_list(RunListOpts {
                    cursor: Some(bad),
                    ..first_page()
                })
                .await
                .unwrap_err(),
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cursor_replayed_elsewhere_is_refused() {
    let name = unique("gecko_runs_cursor_replay");
    let _cleanup = Cleanup(name.clone());
    let rt = runtime_at(LIVE);
    let (db, _) = three_runs(&rt, &name).await;
    let cursor = as_actor(&db, "alice")
        .run_list(first_page())
        .await
        .unwrap()
        .page
        .next_cursor
        .unwrap();
    let with = |cursor: &str| RunListOpts {
        cursor: Some(cursor.to_string()),
        ..first_page()
    };
    // Another actor on the same database and runtime.
    refused_cursor(
        as_actor(&db, "bob")
            .run_list(with(&cursor))
            .await
            .unwrap_err(),
    );
    // The same actor on another database of the same runtime.
    let other = as_actor(&rt.database("gecko_runs_other_db"), "alice");
    refused_cursor(other.run_list(with(&cursor)).await.unwrap_err());
    // The same actor and database through another runtime.
    let restarted = as_actor(&runtime_at(LIVE).database(&name), "alice");
    refused_cursor(restarted.run_list(with(&cursor)).await.unwrap_err());
    // And it still works where it was minted.
    as_actor(&db, "alice")
        .run_list(with(&cursor))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cursor_is_bound_to_its_filters() {
    let name = unique("gecko_runs_cursor_filters");
    let _cleanup = Cleanup(name.clone());
    let (db, _) = three_runs(&runtime_at(LIVE), &name).await;
    let alice = as_actor(&db, "alice");
    let filtered = |kind: Option<&str>, actor: Option<&str>, cursor: Option<String>| RunListOpts {
        kind: kind.map(str::to_string),
        actor: actor.map(|a| ActorName::try_from(a.to_string()).unwrap()),
        cursor,
        ..first_page()
    };
    let cursor = alice
        .run_list(filtered(Some("tool"), None, None))
        .await
        .unwrap()
        .page
        .next_cursor
        .unwrap();
    alice
        .run_list(filtered(Some("tool"), None, Some(cursor.clone())))
        .await
        .expect("the same filters take it");
    for (kind, actor) in [
        (None, None),
        (Some("manual"), None),
        (Some("tool"), Some("alice")),
    ] {
        refused_cursor(
            alice
                .run_list(filtered(kind, actor, Some(cursor.clone())))
                .await
                .unwrap_err(),
        );
    }
}
