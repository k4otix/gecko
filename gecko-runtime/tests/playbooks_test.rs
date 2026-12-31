//! Playbook discovery over a live TypeDB (`localhost:1729`): the query shapes the
//! listing relies on, and the listing and detail reads against what `run` accepts.
//! Each test uses a throwaway database; the real `gecko` database is never reached.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::run_graph_writes;
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    ConnectionOpts, Database, GeckoConfig, GeckoRuntime, NON_BLANK, PlaybookLifecycle,
    PlaybookListOpts, PlaybookListOutcome, PlaybookTimeout, QueryOpts, QueryPayload, RuntimeError,
};
use serde_json::Value as Json;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

const LIVE: &str = "127.0.0.1:1729";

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

/// Deletes the database when the test ends, however it ends.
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

fn conn_opts() -> ConnectionOpts {
    ConnectionOpts {
        address: Some(LIVE.to_string()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
}

fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(GeckoConfig::default(), conn_opts())
}

/// One playbook file: its file stem, extra frontmatter lines, and its program.
type PlaybookFile<'a> = (&'a str, &'a str, &'a str);

/// Writes an OKF bundle named `name` under `dir` with `playbooks` in `playbooks/`,
/// and returns its root.
fn write_bundle(dir: &Path, name: &str, playbooks: &[PlaybookFile]) -> PathBuf {
    let okf = dir.join(name);
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        serde_json::json!({ "name": name }).to_string(),
    )
    .unwrap();
    for (file, extra, code) in playbooks {
        std::fs::write(
            okf.join("playbooks").join(format!("{file}.md")),
            format!(
                "---\ntype: playbook\ntitle: {file}\nengine: quickjs\n{extra}---\n\n# {file}\n\n\
                 ```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    }
    okf
}

/// Runs one parameterized write against `db` and commits it.
async fn raw_write(db: &str, tql: &str, vars: &[&str], values: Vec<GraphValue>) {
    let mut router = shared().router(db);
    let tx = router.begin_write().await.expect("write tx");
    run_graph_writes(
        &tx,
        &[GraphWrite::single(
            tql,
            vars.iter().map(|v| v.to_string()).collect(),
            values,
        )],
    )
    .await
    .unwrap_or_else(|e| panic!("raw write failed: {e}\n{tql}"));
    tx.commit().await.expect("commit");
}

/// Inserts a concept with `id` and one `code-block` per entry of `code`.
async fn insert_concept(db: &str, id: &str, code: &[&str]) {
    raw_write(
        db,
        "given $id: string; insert $c isa concept, has concept-id == $id;",
        &["id"],
        vec![id.into()],
    )
    .await;
    for block in code {
        raw_write(
            db,
            "given $id: string, $code: string; \
             match $c isa concept, has concept-id $cid; $cid == $id; \
             insert $c has code-block == $code;",
            &["id", "code"],
            vec![id.into(), (*block).into()],
        )
        .await;
    }
}

/// Adds `id` to the bundle `bundle`, creating the bundle when it is new.
async fn contain(db: &str, bundle: &str, id: &str) {
    raw_write(
        db,
        "given $bn: string; match not { $x isa bundle, has bundle-name $xn; $xn == $bn; }; \
         insert $b isa bundle, has bundle-name == $bn;",
        &["bn"],
        vec![bundle.into()],
    )
    .await;
    raw_write(
        db,
        "given $bn: string, $id: string; \
         match $b isa bundle, has bundle-name $n; $n == $bn; \
               $c isa concept, has concept-id $cid; $cid == $id; \
         insert (container: $b, member: $c) isa containment;",
        &["bn", "id"],
        vec![bundle.into(), id.into()],
    )
    .await;
}

/// The documents of the parameterless read `tql`.
async fn read(db: &Database, tql: &str) -> Vec<Json> {
    match db
        .query(tql, QueryOpts { limit: Some(1000) })
        .await
        .unwrap_or_else(|e| panic!("query failed: {e}\n{tql}"))
        .payload
    {
        QueryPayload::Documents { documents } => documents,
        QueryPayload::Ok => Vec::new(),
        other => panic!("expected documents, got {other:?}"),
    }
}

/// The documents of the read `tql` with one row binding `vars` to string `values`.
async fn read_given(db: &str, tql: &str, vars: &[&str], values: &[&str]) -> Vec<Json> {
    let mut router = shared().router(db);
    let tx = router.begin_read().await.expect("read tx");
    let mut given = GivenRows::new(vars.iter().map(|v| v.to_string()).collect(), 1);
    given
        .push_row(
            values
                .iter()
                .map(|v| GivenRowEntry::Value(Value::String(v.to_string())))
                .collect(),
        )
        .expect("bind");
    let answer = tx
        .query_with_rows(tql, given)
        .await
        .unwrap_or_else(|e| panic!("query failed: {e}\n{tql}"));
    let mut docs = Vec::new();
    let mut stream = answer.into_documents();
    while let Some(doc) = stream.next().await {
        let doc = doc.expect("document");
        docs.push(serde_json::to_value(doc.into_json()).expect("json"));
    }
    docs
}

/// The `id` of each document.
fn ids(docs: &[Json]) -> BTreeSet<String> {
    docs.iter()
        .map(|d| d["id"].as_str().expect("id").to_string())
        .collect()
}

/// A synced one-playbook bundle `rig` (`playbooks/p`) in a fresh database.
async fn rig_db(prefix: &str) -> (tempfile::TempDir, String, Cleanup, Database) {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.sync_okf(&write_bundle(tmp.path(), "rig", &[("p", "", "1")]))
        .await
        .expect("sync");
    (tmp, name, cleanup, db)
}

/// `NON_BLANK` keeps exactly the code blocks `str::trim` leaves non-empty.
#[tokio::test(flavor = "multi_thread")]
async fn non_blank_like_matches_what_trim_keeps() {
    let (_tmp, name, _cleanup, db) = rig_db("gecko_pb_like").await;
    let blocks = [
        ("t/ws", "   \n\t "),
        ("t/ff", "\u{000C}"),
        ("t/nbsp", "\u{00A0}"),
        ("t/multi", "\n\nx = 1\n"),
        ("t/x", "x"),
    ];
    for (id, code) in blocks {
        insert_concept(&name, id, &[code]).await;
    }
    let expected: BTreeSet<String> = std::iter::once("playbooks/p".to_string())
        .chain(
            blocks
                .iter()
                .filter(|(_, code)| !code.trim().is_empty())
                .map(|(id, _)| id.to_string()),
        )
        .collect();

    let docs = read(
        &db,
        &format!(
            "match $c isa concept, has concept-id $cid, has code-block $cb; \
             $cb like {NON_BLANK}; fetch {{ \"id\": $cid }};"
        ),
    )
    .await;
    assert_eq!(ids(&docs), expected);
}

/// The listing's guards give one row per concept, however many code blocks and
/// bundles it has, with or without a bound value.
#[tokio::test(flavor = "multi_thread")]
async fn guards_yield_one_row_per_concept() {
    let (_tmp, name, _cleanup, db) = rig_db("gecko_pb_guards").await;
    insert_concept(&name, "t/two", &["a", "b"]).await;
    contain(&name, "rig", "t/two").await;
    contain(&name, "other", "t/two").await;

    let body = format!(
        "match $c isa concept, has concept-id $cid; {{after}}
           not {{ $c has retired-at $r; }};
           not {{ not {{ $c has code-block $cb; $cb like {NON_BLANK}; }}; }};
         sort $cid asc; limit 10;
         fetch {{ \"id\": $cid,
           \"bundles\": [ match $k isa containment, links (container: $b, member: $c);
                          $b has bundle-name $bn; fetch {{ \"n\": $bn }}; ] }};"
    );
    let plain = read(&db, &body.replace("{after}", "")).await;
    let bound = read_given(
        &name,
        &format!(
            "given $after: string;\n{}",
            body.replace("{after}", "$cid > $after;")
        ),
        &["after"],
        &[""],
    )
    .await;
    for docs in [plain, bound] {
        let two: Vec<&Json> = docs.iter().filter(|d| d["id"] == "t/two").collect();
        assert_eq!(two.len(), 1, "{docs:?}");
        let bundles: BTreeSet<&str> = two[0]["bundles"]
            .as_array()
            .expect("bundles")
            .iter()
            .map(|b| b["n"].as_str().expect("name"))
            .collect();
        assert_eq!(bundles, BTreeSet::from(["other", "rig"]), "{docs:?}");
        assert_eq!(
            ids(&docs),
            BTreeSet::from(["playbooks/p".into(), "t/two".into()])
        );
    }
}

/// `run` takes a concept's first non-blank program, whatever order its blocks are
/// stored in, and the listing shows that concept.
#[tokio::test(flavor = "multi_thread")]
async fn a_blank_first_code_block_still_runs() {
    let (_tmp, name, _cleanup, db) = rig_db("gecko_pb_blank_first").await;
    insert_concept(&name, "t/blank_first", &["  ", "({ ok: true })"]).await;
    let run = db
        .run_playbook("t/blank_first", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("the concept runs");
    assert!(run.execution.success(), "{run:?}");
    let listed = listed_ids(&db.playbook_list(page(None, 50, None)).await.expect("list"));
    assert!(listed.contains(&"t/blank_first".to_string()), "{listed:?}");
}

/// Two synced bundles plus raw-written edge cases:
/// - `alpha`: `playbooks/a1` (scoped, timed, deprecated, a second program),
///   `playbooks/a2` (also in `beta`), `notes/plain` (no program);
/// - `beta`: `playbooks/b1` (an over-ceiling stored timeout);
/// - uncontained: `old/r` (retired), `blank/w` (whitespace-only program),
///   `loose/x` (runnable, no body).
async fn two_bundle_rig(prefix: &str) -> (tempfile::TempDir, String, Cleanup, Database) {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    let alpha = write_bundle(
        tmp.path(),
        "alpha",
        &[
            (
                "a1",
                "scopes: [mem:recall]\ntimeout-ms: 500\nstatus: deprecated\n",
                "1",
            ),
            ("a2", "", "2"),
        ],
    );
    std::fs::create_dir_all(alpha.join("notes")).unwrap();
    std::fs::write(
        alpha.join("notes/plain.md"),
        "---\ntype: note\ntitle: plain\n---\n\n# plain\n\nNo program here.\n",
    )
    .unwrap();
    db.sync_okf(&alpha).await.expect("sync alpha");
    let beta = write_bundle(tmp.path(), "beta", &[("b1", "", "3")]);
    db.sync_okf(&beta).await.expect("sync beta");

    insert_concept(&name, "old/r", &["1"]).await;
    raw_write(
        &name,
        "given $id: string; match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has retired-at 2026-01-01T00:00:00;",
        &["id"],
        vec!["old/r".into()],
    )
    .await;
    insert_concept(&name, "blank/w", &["   \n"]).await;
    insert_concept(&name, "loose/x", &["4"]).await;
    contain(&name, "beta", "playbooks/a2").await;
    raw_write(
        &name,
        "given $id: string, $code: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has code-block == $code;",
        &["id", "code"],
        vec!["playbooks/a1".into(), "5".into()],
    )
    .await;
    raw_write(
        &name,
        "given $id: string, $t: integer; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has timeout-ms == $t;",
        &["id", "t"],
        vec!["playbooks/b1".into(), GraphValue::Long(700_000)],
    )
    .await;
    (tmp, name, cleanup, db)
}

fn page(bundle: Option<&str>, limit: usize, cursor: Option<&str>) -> PlaybookListOpts {
    PlaybookListOpts {
        bundle: bundle.map(str::to_string),
        limit: NonZeroUsize::new(limit),
        cursor: cursor.map(str::to_string),
        ..PlaybookListOpts::default()
    }
}

fn listed_ids(outcome: &PlaybookListOutcome) -> Vec<String> {
    outcome
        .playbooks
        .iter()
        .map(|p| p.concept_id.clone())
        .collect()
}

/// Every concept is listed exactly when `run` accepts it: `run` refuses an unlisted
/// one as not found, retired or not executable, and nothing listed that way.
async fn assert_listing_matches_run(db: &Database) {
    let all = ids(&read(
        db,
        r#"match $c isa concept, has concept-id $id; fetch { "id": $id };"#,
    )
    .await);
    let listed: BTreeSet<String> =
        listed_ids(&db.playbook_list(page(None, 200, None)).await.expect("list"))
            .into_iter()
            .collect();
    for id in all {
        let refused = matches!(
            db.run_playbook(&id, gecko_runtime::RunOpts::cli(false))
                .await,
            Err(RuntimeError::NotFound { .. }
                | RuntimeError::ConceptRetired { .. }
                | RuntimeError::NotExecutable { .. })
        );
        assert_eq!(
            listed.contains(&id),
            !refused,
            "`{id}`: listed {} but run refused it: {refused}",
            listed.contains(&id)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_exactly_what_run_accepts() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_list").await;
    assert_listing_matches_run(&db).await;

    let out = db.playbook_list(page(None, 50, None)).await.expect("list");
    assert_eq!(
        listed_ids(&out),
        ["loose/x", "playbooks/a1", "playbooks/a2", "playbooks/b1"]
    );
    assert!(!out.has_more);
    assert_eq!(out.next_cursor, None);
    let row = |id: &str| out.playbooks.iter().find(|p| p.concept_id == id).unwrap();
    let a1 = row("playbooks/a1");
    assert_eq!(a1.scopes, ["mem:recall"]);
    assert_eq!(a1.timeout, PlaybookTimeout::Valid(500));
    assert_eq!(a1.okf_status.as_deref(), Some("deprecated"));
    assert_eq!(a1.title.as_deref(), Some("a1"));
    assert_eq!(row("playbooks/a2").bundles, ["alpha", "beta"]);
    assert!(row("loose/x").bundles.is_empty());
    assert!(
        matches!(&row("playbooks/b1").timeout, PlaybookTimeout::Invalid(m) if m.contains("timeout-ms")),
        "{:?}",
        row("playbooks/b1")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sample_bundle_lists_what_run_accepts() {
    let name = unique("gecko_pb_sample");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sample-bundle");
    db.sync_okf(&sample).await.expect("sync the sample bundle");
    assert_listing_matches_run(&db).await;
    let listed = listed_ids(&db.playbook_list(page(None, 50, None)).await.expect("list"));
    assert!(
        listed.contains(&"playbooks/hello_js".to_string()),
        "{listed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn paging_with_limit_one_walks_every_playbook_once() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_paging").await;
    let all = listed_ids(&db.playbook_list(page(None, 50, None)).await.expect("list"));
    let mut walked = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let out = db
            .playbook_list(page(None, 1, cursor.as_deref()))
            .await
            .expect("page");
        assert_eq!(out.playbooks.len(), 1, "{out:?}");
        walked.extend(listed_ids(&out));
        if !out.has_more {
            assert_eq!(out.next_cursor, None);
            break;
        }
        cursor = Some(out.next_cursor.expect("a cursor while more follow"));
    }
    assert_eq!(walked, all);
}

#[tokio::test(flavor = "multi_thread")]
async fn bundle_filters_by_containment() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_bundle").await;
    let out = db
        .playbook_list(page(Some("beta"), 50, None))
        .await
        .expect("list");
    assert_eq!(listed_ids(&out), ["playbooks/a2", "playbooks/b1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_bundle_lists_nothing() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_nobundle").await;
    let out = db
        .playbook_list(page(Some("nope"), 50, None))
        .await
        .expect("list");
    assert!(out.playbooks.is_empty() && !out.has_more, "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cursor_past_a_deleted_concept_continues() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_cursor").await;
    let out = db
        .playbook_list(page(None, 50, Some("playbooks/a15")))
        .await
        .expect("list");
    assert_eq!(listed_ids(&out), ["playbooks/a2", "playbooks/b1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn playbook_returns_the_body() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_body").await;
    let detail = db.playbook("playbooks/a1").await.expect("open");
    assert_eq!(detail.playbook.concept_id, "playbooks/a1");
    assert_eq!(detail.playbook.timeout, PlaybookTimeout::Valid(500));
    let body = detail.body.expect("a body");
    assert!(
        body.contains("# a1") && body.contains("```javascript"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn playbook_refuses_what_run_refuses() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_refuse").await;
    assert!(
        matches!(
            db.playbook("nope/x").await,
            Err(RuntimeError::NotFound { .. })
        ),
        "unknown id"
    );
    assert!(
        matches!(
            db.playbook("old/r").await,
            Err(RuntimeError::ConceptRetired { .. })
        ),
        "retired"
    );
    for id in ["notes/plain", "blank/w"] {
        assert!(
            matches!(
                db.playbook(id).await,
                Err(RuntimeError::NotExecutable { .. })
            ),
            "{id}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn playbook_reports_a_bad_timeout_without_failing() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_badtimeout").await;
    let detail = db.playbook("playbooks/b1").await.expect("open");
    assert!(
        matches!(&detail.playbook.timeout, PlaybookTimeout::Invalid(m) if m.contains("timeout-ms")),
        "{detail:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn playbook_without_a_body_opens() {
    let (_tmp, _name, _cleanup, db) = two_bundle_rig("gecko_pb_nobody").await;
    let detail = db.playbook("loose/x").await.expect("open");
    assert_eq!(detail.body, None);
    assert!(detail.playbook.bundles.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn playbook_matches_the_id_literally() {
    let (_tmp, name, _cleanup, db) = two_bundle_rig("gecko_pb_literal").await;
    for id in ["playbooks/.*", "playbooks/a\"b", "playbooks/a1 "] {
        assert!(
            matches!(db.playbook(id).await, Err(RuntimeError::NotFound { .. })),
            "{id:?}"
        );
    }
    // An id made of metacharacters opens exactly itself, and paging walks past it.
    let odd = "odd/.*\"[x";
    insert_concept(&name, odd, &["1"]).await;
    assert_eq!(
        db.playbook(odd).await.expect("open").playbook.concept_id,
        odd
    );
    let first = db
        .playbook_list(page(None, 1, Some("loose/x")))
        .await
        .expect("page");
    assert_eq!(listed_ids(&first), [odd]);
    let rest = db
        .playbook_list(page(None, 50, first.next_cursor.as_deref()))
        .await
        .expect("next page");
    assert_eq!(
        listed_ids(&rest),
        ["playbooks/a1", "playbooks/a2", "playbooks/b1"]
    );
}

/// A failure of the reads' own query is an internal error, never a query error the
/// caller did not send: here, a database with no concept type.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_playbook_query_is_internal() {
    let name = unique("gecko_pb_noschema");
    let _cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .ensure_database()
        .await
        .expect("an empty database");
    let db = runtime().database(&name);
    let list = db.playbook_list(page(None, 5, None)).await.unwrap_err();
    assert!(matches!(list, RuntimeError::Internal { .. }), "{list:?}");
    let one = db.playbook("playbooks/x").await.unwrap_err();
    assert!(matches!(one, RuntimeError::Internal { .. }), "{one:?}");
}

/// Records every runtime event it is sent.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<gecko_runtime::RuntimeEvent>>);

impl Recorder {
    fn events(&self) -> Vec<gecko_runtime::RuntimeEvent> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl gecko_runtime::Observer for Recorder {
    fn event(&self, event: gecko_runtime::RuntimeEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

/// A playbook that logs, writes one episode, then spins until it is stopped.
const OBSERVE_THEN_LOOP: PlaybookFile<'static> = (
    "observe_then_loop",
    "scopes: [mem:observe]\ntimeout-ms: 60000\n",
    r#"console.log("looping"); mem.observe("before the cancel"); while (true) {}"#,
);

/// How many episodes `db` holds.
async fn episodes(db: &Database) -> usize {
    let out = db
        .query("match $e isa episode; select $e;", QueryOpts::default())
        .await
        .expect("query episodes");
    match out.payload {
        QueryPayload::Rows { rows } => rows.len(),
        other => panic!("expected rows, got {other:?}"),
    }
}

/// A synced database holding `observe_then_loop` and `echo`.
async fn cancel_bundle(tmp: &Path) -> (Database, Cleanup) {
    let name = unique("gecko_cancel");
    let cleanup = Cleanup(name.clone());
    let okf = write_bundle(
        tmp,
        &name,
        &[OBSERVE_THEN_LOOP, ("echo", "", "({ echoed: 1 })")],
    );
    let db = runtime().database(&name);
    db.sync_okf(&okf).await.expect("sync");
    (db, cleanup)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_raised_before_the_run_returns_cancelled_without_resolving() {
    let tmp = tempfile::tempdir().unwrap();
    let (db, _cleanup) = cancel_bundle(tmp.path()).await;
    let recorder = Arc::new(Recorder::default());
    let cancel = Arc::new(gecko_runtime::RunControl::default());
    cancel.request();
    let exit = db
        .with_observer(recorder.clone())
        .run_playbook_cancellable(
            "playbooks/observe_then_loop",
            gecko_runtime::RunOpts::cli(false),
            &cancel,
        )
        .await
        .expect("run");
    assert!(
        matches!(exit, gecko_runtime::PlaybookRunExit::Cancelled),
        "{exit:?}"
    );
    let events = recorder.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, gecko_runtime::RuntimeEvent::ExecutingPlaybook { .. }))
    );
    assert!(
        !events.iter().any(|e| matches!(
            e,
            gecko_runtime::RuntimeEvent::PlaybookResolved { .. }
                | gecko_runtime::RuntimeEvent::PlaybookLog { .. }
        )),
        "{events:?}"
    );
    assert_eq!(episodes(&db).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_playbook_cancelled_mid_run_returns_cancelled_with_its_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let (db, _cleanup) = cancel_bundle(tmp.path()).await;
    let recorder = Arc::new(Recorder::default());
    let cancel = Arc::new(gecko_runtime::RunControl::default());
    let run = {
        let (db, cancel, recorder) = (db.clone(), Arc::clone(&cancel), recorder.clone());
        tokio::spawn(async move {
            db.with_observer(recorder)
                .run_playbook_cancellable(
                    "playbooks/observe_then_loop",
                    gecko_runtime::RunOpts::cli(false),
                    &cancel,
                )
                .await
        })
    };
    let marked = async {
        while episodes(&db).await == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), marked)
        .await
        .expect("the playbook wrote its marker episode");
    cancel.request();
    let exit = tokio::time::timeout(std::time::Duration::from_secs(10), run)
        .await
        .expect("the run stopped")
        .expect("the run task")
        .expect("run");
    assert!(
        matches!(exit, gecko_runtime::PlaybookRunExit::Cancelled),
        "{exit:?}"
    );
    assert!(
        recorder.events().iter().any(|e| matches!(
            e,
            gecko_runtime::RuntimeEvent::PlaybookLog { line } if line == "looping"
        )),
        "{:?}",
        recorder.events()
    );
    assert_eq!(episodes(&db).await, 1, "what the run committed stays");
}

#[tokio::test(flavor = "multi_thread")]
async fn run_playbook_is_unchanged_for_a_normal_run() {
    let tmp = tempfile::tempdir().unwrap();
    let (db, _cleanup) = cancel_bundle(tmp.path()).await;
    let run = db
        .run_playbook("playbooks/echo", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
}

/// One titled playbook file: its file stem, title, extra frontmatter lines, and its
/// program.
type TitledFile<'a> = (&'a str, &'a str, &'a str, &'a str);

/// Writes an OKF bundle named `name` under `dir` with `playbooks` in `playbooks/`,
/// each with its own title, and returns its root.
fn write_titled_bundle(dir: &Path, name: &str, playbooks: &[TitledFile]) -> PathBuf {
    let okf = dir.join(name);
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        serde_json::json!({ "name": name }).to_string(),
    )
    .unwrap();
    for (file, title, extra, code) in playbooks {
        std::fs::write(
            okf.join("playbooks").join(format!("{file}.md")),
            format!(
                "---\ntype: playbook\ntitle: \"{title}\"\nengine: quickjs\n{extra}---\n\n\
                 # {file}\n\n```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    }
    okf
}

/// The bundle `life`: playbooks across OKF lifecycle states and search texts.
async fn lifecycle_rig(prefix: &str) -> (tempfile::TempDir, String, Cleanup, Database) {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    let life = write_titled_bundle(
        tmp.path(),
        "life",
        &[
            (
                "old",
                "Alert TRIAGE",
                "status: deprecated\nsuperseded_by: new.md\n\
                 stale_after: 2000-01-01T00:00:00Z\ndescription: triage alerts\n",
                "1",
            ),
            ("new", "new", "", "2"),
            (
                "draft_one",
                "draft one",
                "status: draft\nstale_after: 2999-01-01T00:00:00Z\n",
                "3",
            ),
            ("a.b", "a.b(", "", "4"),
            ("été", "Été", "", "5"),
            ("triple", "triple", "description: triple\n", "6"),
            (
                "broken",
                "broken",
                "status: draft\n",
                "throw new Error(\"x\");",
            ),
        ],
    );
    db.sync_okf(&life).await.expect("sync life");
    (tmp, name, cleanup, db)
}

fn filtered(f: impl FnOnce(&mut PlaybookListOpts)) -> PlaybookListOpts {
    let mut opts = PlaybookListOpts::default();
    f(&mut opts);
    opts
}

async fn list_ids(db: &Database, opts: PlaybookListOpts) -> Vec<String> {
    listed_ids(&db.playbook_list(opts).await.expect("list"))
}

#[tokio::test(flavor = "multi_thread")]
async fn prefix_filters_case_sensitively() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_prefix").await;
    let by = |p: &str| filtered(|o| o.prefix = Some(p.to_string()));
    assert_eq!(list_ids(&db, by("playbooks/a")).await, ["playbooks/a.b"]);
    assert!(list_ids(&db, by("PLAYBOOKS/")).await.is_empty());
    assert_eq!(list_ids(&db, by("playbooks/é")).await, ["playbooks/été"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn prefix_range_follows_code_point_order() {
    let (_tmp, name, _cleanup, db) = rig_db("pb_prefix_order").await;
    insert_concept(&name, "z/\u{D7FF}a", &["1"]).await;
    insert_concept(&name, "z/\u{10000}", &["2"]).await;
    let opts = filtered(|o| o.prefix = Some("z/\u{D7FF}".to_string()));
    assert_eq!(list_ids(&db, opts).await, ["z/\u{D7FF}a"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn q_ignores_case_over_id_title_and_description() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_q_case").await;
    let by = |q: &str| filtered(|o| o.q = Some(q.to_string()));
    assert_eq!(list_ids(&db, by("triage")).await, ["playbooks/old"]);
    assert_eq!(list_ids(&db, by("ALERTS")).await, ["playbooks/old"]);
    assert_eq!(list_ids(&db, by("ÉTÉ")).await, ["playbooks/été"]);
    assert_eq!(
        list_ids(&db, by("DRAFT_one")).await,
        ["playbooks/draft_one"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn q_matches_metacharacters_literally() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_q_meta").await;
    let by = |q: &str| filtered(|o| o.q = Some(q.to_string()));
    assert_eq!(list_ids(&db, by("a.b(")).await, ["playbooks/a.b"]);
    assert!(list_ids(&db, by("a\\")).await.is_empty());
    assert!(list_ids(&db, by("\"")).await.is_empty());
    assert!(list_ids(&db, by(".*")).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_q_match_on_three_fields_is_listed_once_across_pages() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_q_once").await;
    let page = db
        .playbook_list(filtered(|o| {
            o.q = Some("triple".to_string());
            o.limit = NonZeroUsize::new(1);
        }))
        .await
        .expect("list");
    assert_eq!(listed_ids(&page), ["playbooks/triple"]);
    assert!(!page.has_more, "a duplicated row would set has_more");
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_combine_with_bundle_and_paging() {
    let (tmp, _name, _cleanup, db) = lifecycle_rig("pb_combine").await;
    let other = write_bundle(
        tmp.path(),
        "other",
        &[("old2", "status: deprecated\n", "7")],
    );
    db.sync_okf(&other).await.expect("sync other");
    let deprecated = |o: &mut PlaybookListOpts| o.okf_status = Some("deprecated".to_string());
    let in_life = filtered(|o| {
        deprecated(o);
        o.bundle = Some("life".to_string());
    });
    assert_eq!(list_ids(&db, in_life).await, ["playbooks/old"]);
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = db
            .playbook_list(filtered(|o| {
                deprecated(o);
                o.limit = NonZeroUsize::new(1);
                o.cursor = cursor.clone();
            }))
            .await
            .expect("page");
        seen.extend(listed_ids(&page));
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(seen, ["playbooks/old", "playbooks/old2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn okf_status_and_stale_filter_as_the_concept_list_does() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_status").await;
    let status = |s: &str| filtered(|o| o.okf_status = Some(s.to_string()));
    assert_eq!(
        list_ids(&db, status("stable")).await,
        [
            "playbooks/a.b",
            "playbooks/new",
            "playbooks/triple",
            "playbooks/été"
        ]
    );
    assert_eq!(list_ids(&db, status("deprecated")).await, ["playbooks/old"]);
    let stale = |s: bool| filtered(|o| o.stale = Some(s));
    assert_eq!(list_ids(&db, stale(true)).await, ["playbooks/old"]);
    let all = list_ids(&db, PlaybookListOpts::default()).await;
    let fresh: Vec<String> = all.into_iter().filter(|id| id != "playbooks/old").collect();
    assert_eq!(list_ids(&db, stale(false)).await, fresh);
}

#[tokio::test(flavor = "multi_thread")]
async fn summaries_carry_lifecycle() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_summary_life").await;
    let listed = db
        .playbook_list(PlaybookListOpts::default())
        .await
        .expect("list");
    let row = |id: &str| {
        listed
            .playbooks
            .iter()
            .find(|p| p.concept_id == id)
            .unwrap_or_else(|| panic!("{id} listed"))
            .clone()
    };
    let epoch_2000 = chrono::DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
        .unwrap()
        .to_utc();
    let old = row("playbooks/old");
    assert_eq!(old.superseded_by, ["playbooks/new"]);
    assert_eq!(old.stale_after, Some(epoch_2000));
    assert!(old.is_stale);
    let draft = row("playbooks/draft_one");
    assert!(draft.stale_after.is_some() && !draft.is_stale);
    assert!(row("playbooks/new").superseded_by.is_empty());
    let detail = db.playbook("playbooks/old").await.expect("detail");
    assert_eq!(detail.playbook, old);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_reports_its_lifecycle_and_still_runs() {
    let (_tmp, _name, _cleanup, db) = lifecycle_rig("pb_run_life").await;
    let old = db
        .run_playbook("playbooks/old", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run old");
    assert!(old.execution.success(), "{old:?}");
    assert_eq!(
        old.lifecycle,
        Some(PlaybookLifecycle {
            okf_status: Some("deprecated".into()),
            superseded_by: vec!["playbooks/new".into()],
            stale_after: Some(
                chrono::DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
                    .unwrap()
                    .to_utc()
            ),
            is_stale: true,
        })
    );
    let new = db
        .run_playbook("playbooks/new", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run new");
    assert_eq!(new.lifecycle, None);
    let broken = db
        .run_playbook("playbooks/broken", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run broken");
    assert!(!broken.execution.success(), "{broken:?}");
    assert_eq!(
        broken.lifecycle.and_then(|l| l.okf_status).as_deref(),
        Some("draft")
    );
}

/// Tries to assert its argument `text` and to recall, and says how each went.
const TRIES: &str = "const tried = (f) => { try { f(); return \"ok\"; } catch (e) { return String(e); } };\n\
     ({ asserted: tried(() => mem.assert(gecko.args.text, [])), \
        recalled: tried(() => mem.recall(\"anything\")) })";
const TRIES_SCOPES: &str = "scopes: [mem:assert, mem:recall]\n";

/// Runs `playbooks/{name}`, which holds [`TRIES`], and returns what its assert said.
/// Checks that the outcome names exactly `off`, that the recall worked, and that a belief
/// was written if and only if the assert says so.
async fn try_run(db: &Database, name: &str, opts: gecko_runtime::RunOpts, off: &[&str]) -> String {
    let text = unique("belief");
    let args = serde_json::json!({ "text": text });
    let run = db
        .run_playbook(
            &format!("playbooks/{name}"),
            opts.with_args(args.as_object().cloned()),
        )
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(run.revoked_scopes, off, "{run:?}");
    let output = run.execution.output;
    assert_eq!(output["recalled"], "ok", "{output}");
    let asserted = output["asserted"].as_str().expect("a string").to_string();
    let written = read(
        db,
        &format!("match $b isa belief, has title \"{text}\"; fetch {{ \"id\": $b.concept-id }};"),
    )
    .await;
    assert_eq!(written.len(), usize::from(asserted == "ok"), "{asserted}");
    asserted
}

/// A person's switches on `mem:assert` and `mem:recall`, by scope.
async fn switches(db: &Database, name: &str) -> Vec<(String, bool)> {
    db.playbook(&format!("playbooks/{name}"))
        .await
        .expect("open")
        .permissions
        .into_iter()
        .map(|p| (p.scope, p.allowed))
        .collect()
}

fn agents() -> gecko_runtime::RunOpts {
    gecko_runtime::RunOpts::cli(false)
}

const TURNED_OFF: &str = "scope 'mem:assert' is turned off for this playbook";

/// catches: a switch that is stored and not applied, or applied to agents' runs alone, or to
/// another playbook, or that cannot be turned on again.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_turned_off_stops_its_calls_and_no_others() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.sync_okf(&write_bundle(
        tmp.path(),
        "rig",
        &[
            ("p", TRIES_SCOPES, TRIES),
            (
                "q",
                "scopes: [mem:assert, mem:recall, other:thing]\n",
                TRIES,
            ),
        ],
    ))
    .await
    .expect("sync");

    let set = db
        .set_playbook_permission("playbooks/p", "mem:assert", false, None)
        .await
        .expect("turn off");
    assert_eq!(set.concept_id, "playbooks/p");
    let opened = db.playbook("playbooks/p").await.expect("open").permissions;
    assert_eq!(set.permissions, opened);
    assert_eq!(
        switches(&db, "p").await,
        [("mem:assert".into(), false), ("mem:recall".into(), true)]
    );
    for opts in [agents(), gecko_runtime::RunOpts::cli(true)] {
        let said = try_run(&db, "p", opts, &["mem:assert"]).await;
        assert!(said.contains(TURNED_OFF), "{said}");
    }
    assert_eq!(try_run(&db, "q", agents(), &[]).await, "ok");

    let described: Vec<(String, bool)> = db
        .playbook("playbooks/q")
        .await
        .expect("open")
        .permissions
        .into_iter()
        .map(|p| (p.scope, p.description.is_some()))
        .collect();
    assert_eq!(
        described,
        [
            ("mem:assert".into(), true),
            ("mem:recall".into(), true),
            ("other:thing".into(), false)
        ]
    );

    let undeclared = db
        .set_playbook_permission("playbooks/p", "mem:end", false, None)
        .await;
    assert!(
        matches!(&undeclared, Err(RuntimeError::InvalidInput { field, .. }) if field == "scope"),
        "{undeclared:?}"
    );

    db.set_playbook_permission("playbooks/p", "mem:assert", true, None)
        .await
        .expect("turn on");
    assert_eq!(try_run(&db, "p", agents(), &[]).await, "ok");
}

/// catches: a sync that turns a scope on again.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_outlives_what_a_sync_does() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_sync");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    let sync = async |playbooks: &[PlaybookFile<'_>]| {
        let dir = tmp.path().join("rig");
        let _ = std::fs::remove_dir_all(&dir);
        db.sync_okf(&write_bundle(tmp.path(), "rig", playbooks))
            .await
            .expect("sync");
    };
    let keep = ("keep", "", "1");
    let whole = ("p", TRIES_SCOPES, TRIES);
    sync(&[keep, whole]).await;
    db.set_playbook_permission("playbooks/p", "mem:assert", false, None)
        .await
        .expect("turn off");

    let edited = format!("{TRIES} // edited");
    sync(&[keep, ("p", TRIES_SCOPES, &edited)]).await;
    let said = try_run(&db, "p", agents(), &["mem:assert"]).await;
    assert!(said.contains(TURNED_OFF), "after an edit: {said}");

    sync(&[keep, ("p", "scopes: [mem:recall]\n", TRIES)]).await;
    assert_eq!(switches(&db, "p").await, [("mem:recall".into(), true)]);
    let said = try_run(&db, "p", agents(), &[]).await;
    assert!(said.contains("not granted to this concept"), "{said}");

    sync(&[keep]).await;
    let gone = db.playbook("playbooks/p").await;
    assert!(
        matches!(gone, Err(RuntimeError::NotFound { .. })),
        "{gone:?}"
    );

    sync(&[keep, whole]).await;
    let said = try_run(&db, "p", agents(), &["mem:assert"]).await;
    assert!(said.contains(TURNED_OFF), "once it is back: {said}");
}

/// catches: an upgrade that stops every playbook of a database made before it, or that
/// refuses a switch without naming the remedy.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_made_before_the_switches_still_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_old");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.sync_okf(&write_bundle(
        tmp.path(),
        "rig",
        &[("p", TRIES_SCOPES, TRIES)],
    ))
    .await
    .expect("sync");
    shared()
        .router(&name)
        .apply_schema("undefine playbook-revocation; revoked-playbook; revoked-scope;")
        .await
        .expect("take the types away");

    assert_eq!(try_run(&db, "p", agents(), &[]).await, "ok");
    assert!(switches(&db, "p").await.iter().all(|(_, allowed)| *allowed));
    db.set_playbook_permission("playbooks/p", "mem:assert", true, None)
        .await
        .expect("it is on already");
    let refused = db
        .set_playbook_permission("playbooks/p", "mem:assert", false, None)
        .await;
    assert!(
        matches!(&refused, Err(RuntimeError::SchemaMissing { label: Some(l), .. })
            if l == "playbook-revocation"),
        "{refused:?}"
    );

    db.schema_init(None).await.expect("add the types");
    db.set_playbook_permission("playbooks/p", "mem:assert", false, None)
        .await
        .expect("turn off");
    try_run(&db, "p", agents(), &["mem:assert"]).await;
}

/// Two processes at once can each write the same revocation.
///
/// catches: turning on that takes away one of the two, or refuses both.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_written_off_twice_is_turned_on_once() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_twice");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.sync_okf(&write_bundle(
        tmp.path(),
        "rig",
        &[("p", TRIES_SCOPES, TRIES)],
    ))
    .await
    .expect("sync");
    for _ in 0..2 {
        raw_write(
            &name,
            "given $p: string, $s: string; \
             insert $r isa playbook-revocation, has revoked-playbook == $p, has revoked-scope == $s;",
            &["p", "s"],
            vec!["playbooks/p".into(), "mem:assert".into()],
        )
        .await;
    }
    assert_eq!(
        switches(&db, "p").await,
        [("mem:assert".into(), false), ("mem:recall".into(), true)]
    );
    db.set_playbook_permission("playbooks/p", "mem:assert", true, None)
        .await
        .expect("turn on");
    assert_eq!(try_run(&db, "p", agents(), &[]).await, "ok");
}

/// Two people, each on a connection and a write gate of their own as two processes are.
/// One turns a scope off while the other turns another on, which TypeDB can refuse as a
/// conflict.
///
/// catches: one of the two changes lost, or refused as a broken database.
#[tokio::test(flavor = "multi_thread")]
async fn two_changes_at_once_are_both_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_race");
    let _cleanup = Cleanup(name.clone());
    let (one, two) = (runtime().database(&name), runtime().database(&name));
    one.sync_okf(&write_bundle(
        tmp.path(),
        "rig",
        &[("p", TRIES_SCOPES, TRIES)],
    ))
    .await
    .expect("sync");
    one.set_playbook_permission("playbooks/p", "mem:recall", false, None)
        .await
        .expect("turn off");
    for round in 0..10 {
        let assert_on = round % 2 == 1;
        let (a, b) = tokio::join!(
            one.set_playbook_permission("playbooks/p", "mem:assert", assert_on, None),
            two.set_playbook_permission("playbooks/p", "mem:recall", !assert_on, None),
        );
        a.unwrap_or_else(|e| panic!("round {round}, assert: {e:?}"));
        b.unwrap_or_else(|e| panic!("round {round}, recall: {e:?}"));
        assert_eq!(
            switches(&one, "p").await,
            [
                ("mem:assert".into(), assert_on),
                ("mem:recall".into(), !assert_on)
            ],
            "round {round}"
        );
    }
}

/// A server on a real socket that answers every request with `status`, and keeps each.
struct Web {
    port: u16,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Web {
    fn start(status: u16) -> Web {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let head: Vec<String> = BufReader::new(&stream)
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect();
                kept.lock().unwrap().push(head.join("\n"));
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi"
                );
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        Web { port, requests }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// A computer of one person: a `gecko.toml` and a config directory of its own, and the
/// database `name` through them.
struct Desk {
    dir: tempfile::TempDir,
    db: Database,
}

impl Desk {
    fn new(name: &str) -> Desk {
        let dir = tempfile::tempdir().unwrap();
        let db = GeckoRuntime::builder(GeckoConfig::default(), conn_opts())
            .with_owner_files(Self::files(&dir))
            .build()
            .database(name);
        Desk { dir, db }
    }

    fn files(dir: &tempfile::TempDir) -> gecko_runtime::OwnerFiles {
        gecko_runtime::OwnerFiles::Files {
            config: dir.path().join("gecko.toml"),
            dir: Ok(dir.path().join("own")),
        }
    }

    fn connect(&self, web: &Web, table: &str) {
        self.connect_to(web.port, table);
    }

    fn connect_to(&self, port: u16, table: &str) {
        let config = format!("[connection.web]\nurl = \"http://127.0.0.1:{port}/v1\"\n{table}\n");
        std::fs::write(self.dir.path().join("gecko.toml"), config).unwrap();
    }

    async fn permission(&self) -> gecko_runtime::PlaybookPermission {
        self.permission_of("http:web").await
    }

    async fn permission_of(&self, scope: &str) -> gecko_runtime::PlaybookPermission {
        let detail = self.db.playbook("playbooks/p").await.expect("open");
        let mut all = detail.permissions.into_iter();
        all.find(|p| p.scope == scope).expect("declared")
    }

    async fn turn(&self, on: bool, review: Option<&str>) -> Result<(), RuntimeError> {
        self.db
            .set_playbook_permission("playbooks/p", "http:web", on, review)
            .await
            .map(drop)
    }

    /// Runs the playbook; the status its call got, or what it was refused with.
    async fn call(&self) -> Result<u64, String> {
        self.call_as(agents()).await
    }

    async fn call_as(&self, opts: gecko_runtime::RunOpts) -> Result<u64, String> {
        let run = self
            .db
            .run_playbook("playbooks/p", opts)
            .await
            .expect("run");
        assert!(run.execution.success(), "{run:?}");
        let output = &run.execution.output;
        let off = run.revoked_scopes.contains(&"http:web".to_string());
        match output["status"].as_u64() {
            Some(status) => {
                assert!(!off, "{run:?}");
                Ok(status)
            }
            None => {
                assert!(off, "{run:?}");
                Err(output["error"].as_str().expect("an error").to_string())
            }
        }
    }
}

const CALLS_WEB: &str = "(() => { try { return http.get(\"web\", \"x\"); } catch (e) { return { error: String(e) }; } })()";

/// catches: a connection that starts on; an approval that outlives a changed program, scope
/// or connection, that comes back when a sync brings the old program back after *off*, or
/// that another computer takes from the database; a restart needed to see any of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_used_only_as_a_person_approved_it() {
    use gecko_runtime::PermissionReason::{Changed, NoConnection, NotApproved, NotReady};
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_http");
    let _cleanup = Cleanup(name.clone());
    let web = Web::start(200);
    let desk = Desk::new(&name);
    let sync = async |scopes: &str, code: &str| {
        let dir = tmp.path().join("rig");
        let _ = std::fs::remove_dir_all(&dir);
        desk.db
            .sync_okf(&write_bundle(tmp.path(), "rig", &[("p", scopes, code)]))
            .await
            .expect("sync");
    };
    const SCOPES: &str = "scopes: [http:web]\n";
    sync(SCOPES, CALLS_WEB).await;

    let shown = desk.permission().await;
    assert_eq!((shown.allowed, shown.reason), (false, Some(NoConnection)));
    let refused = desk.turn(true, Some("sha256:0")).await;
    assert!(
        matches!(&refused, Err(RuntimeError::InvalidInput { field, .. }) if field == "scope"),
        "{refused:?}"
    );

    desk.connect(&web, "");
    let shown = desk.permission().await;
    assert_eq!((shown.allowed, shown.reason), (false, Some(NotApproved)));
    let refusal = desk.call().await.unwrap_err();
    assert!(refusal.contains("nobody has turned it on"), "{refusal}");
    let missing = desk.turn(true, None).await;
    assert!(
        matches!(&missing, Err(RuntimeError::InvalidInput { field, .. }) if field == "review"),
        "{missing:?}"
    );

    // What was read is no longer what would run: nothing is approved.
    let first = shown.review.expect("a review");
    let edited = format!("{CALLS_WEB} // edited");
    sync(SCOPES, &edited).await;
    let stale = desk.turn(true, Some(&first)).await;
    assert!(
        matches!(&stale, Err(RuntimeError::PermissionStale { .. })),
        "{stale:?}"
    );
    assert_eq!(desk.permission().await.reason, Some(NotApproved));
    assert_eq!(web.requests().len(), 0);

    sync(SCOPES, CALLS_WEB).await;
    desk.turn(true, Some(&first)).await.expect("turn on");
    assert_eq!(desk.permission().await.reason, None);
    assert_eq!(desk.call().await, Ok(200));
    assert!(web.requests()[0].starts_with("GET /v1/x HTTP/1.1"));

    let elsewhere = Desk::new(&name);
    elsewhere.connect(&web, "");
    let reason = elsewhere.permission().await.reason;
    assert_eq!(reason, Some(NotApproved), "on another computer");

    for (scopes, code) in [
        (SCOPES, edited.as_str()),
        ("scopes: [http:web, mem:recall]\n", CALLS_WEB),
    ] {
        sync(scopes, code).await;
        assert_eq!(desk.permission().await.reason, Some(Changed), "{scopes}");
        let refusal = desk.call().await.unwrap_err();
        assert!(
            refusal.contains("changed since it was turned on"),
            "{refusal}"
        );
    }
    sync(SCOPES, CALLS_WEB).await;
    for (table, reason) in [
        ("headers = { x-org = \"other\" }", Some(Changed)),
        ("methods = [\"GET\", \"POST\"]", Some(Changed)),
        ("evidence = true", Some(Changed)),
        ("nonsense = 1", Some(NotReady)),
        ("", None),
    ] {
        desk.connect(&web, table);
        assert_eq!(desk.permission().await.reason, reason, "{table}");
        assert_eq!(desk.call().await.is_ok(), reason.is_none(), "{table}");
    }

    sync(SCOPES, &edited).await;
    desk.turn(false, None).await.expect("turn off");
    sync(SCOPES, CALLS_WEB).await;
    assert_eq!(desk.permission().await.reason, Some(NotApproved));

    // And *off* counts though the playbook no longer declares the connection.
    desk.turn(true, Some(&first)).await.expect("turn on");
    sync("scopes: [mem:recall]\n", CALLS_WEB).await;
    let undeclared = desk.turn(false, None).await;
    assert!(
        matches!(&undeclared, Err(RuntimeError::InvalidInput { field, .. }) if field == "scope"),
        "{undeclared:?}"
    );
    sync(SCOPES, CALLS_WEB).await;
    assert_eq!(desk.permission().await.reason, Some(NotApproved));
    assert_eq!(web.requests().len(), 2, "one for each run that was allowed");
}

/// catches: a run that does not tell the address rule which ports are TypeDB's and the
/// host's own: a playbook could write to the database behind gecko's back.
#[tokio::test(flavor = "multi_thread")]
async fn no_connection_reaches_typedb_or_the_host_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_http_own");
    let _cleanup = Cleanup(name.clone());
    let web = Web::start(200);
    let mut desk = Desk::new(&name);
    desk.db = GeckoRuntime::builder(GeckoConfig::default(), conn_opts())
        .with_owner_files(Desk::files(&desk.dir))
        .with_own_port(web.port)
        .build()
        .database(&name);
    let bundle = write_bundle(
        tmp.path(),
        "rig",
        &[("p", "scopes: [http:web]\n", CALLS_WEB)],
    );
    desk.db.sync_okf(&bundle).await.expect("sync");
    let typedb = conn_opts().address.expect("TypeDB's address");
    let typedb = typedb.rsplit_once(':').unwrap().1.parse().unwrap();
    for port in [typedb, web.port] {
        desk.connect_to(port, "");
        let review = desk.permission().await.review.expect("a review");
        desk.turn(true, Some(&review)).await.expect("turn on");
        let run = desk.db.run_playbook("playbooks/p", agents()).await;
        let output = run.expect("run").execution.output;
        let error = output["error"].as_str().expect("an error");
        assert!(error.contains("the port of TypeDB"), "{port}: {error}");
    }
    assert_eq!(web.requests().len(), 0);
}

/// catches: a model's answer written with a person's authority, which no agent can end; an
/// approval lost, or runs as an agent refused, because of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_with_a_persons_authority_uses_no_connection() {
    use gecko_runtime::RunOpts;
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_http_human");
    let _cleanup = Cleanup(name.clone());
    let web = Web::start(200);
    let desk = Desk::new(&name);
    desk.connect(&web, "");
    let bundle = write_bundle(
        tmp.path(),
        "rig",
        &[("p", "scopes: [http:web]\n", CALLS_WEB)],
    );
    desk.db.sync_okf(&bundle).await.expect("sync");
    let review = desk.permission().await.review.expect("a review");
    desk.turn(true, Some(&review)).await.expect("turn on");

    for human in [RunOpts::cli(true), RunOpts::http(true)] {
        let refusal = desk.call_as(human).await.unwrap_err();
        assert!(refusal.contains("run as human"), "{refusal}");
    }
    assert_eq!(web.requests().len(), 0);
    assert!(desk.permission().await.allowed);
    for agent in [RunOpts::cli(false), RunOpts::http(false), RunOpts::mcp()] {
        assert_eq!(desk.call_as(agent).await, Ok(200));
    }
}

const READS_NOTES: &str = "(() => {\n\
     const { entries } = files.list(\"notes\", \"\");\n\
     const { text } = files.read(\"notes\", entries[0].name);\n\
     const seen = mem.observations().map((o) => o.id);\n\
     return { text, seen: seen.length, id: mem.assert(\"It says \" + gecko.args.n, seen).id };\n\
     })()";

/// catches: a folder that starts on, or that a changed path leaves on; one that a run with a
/// person's authority reads; a decision, a layer or a receipt that is not wired into the run;
/// a file of anybody's words as a tool's fact.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_is_read_only_as_a_person_approved_it() {
    use gecko_runtime::PermissionReason::{Changed, NoFolder, NotApproved};
    const SCOPE: &str = "files:notes";
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_files");
    let _cleanup = Cleanup(name.clone());
    let desk = Desk::new(&name);
    let scopes = "scopes: [files:notes, mem:assert, mem:observations]\n";
    let bundle = write_bundle(tmp.path(), "rig", &[("p", scopes, READS_NOTES)]);
    desk.db.sync_okf(&bundle).await.expect("sync");
    assert_eq!(desk.permission_of(SCOPE).await.reason, Some(NoFolder));

    for (folder, text) in [("one", "first"), ("two", "second")] {
        std::fs::create_dir(tmp.path().join(folder)).unwrap();
        std::fs::write(tmp.path().join(folder).join("n.md"), text).unwrap();
    }
    let give = |folder: &str, evidence: bool| {
        let path = tmp.path().join(folder);
        let config = format!("[folder.notes]\npath = {path:?}\nevidence = {evidence}\n");
        std::fs::write(desk.dir.path().join("gecko.toml"), config).unwrap();
    };
    let run = async |n: &str, opts: gecko_runtime::RunOpts| {
        let args = serde_json::json!({ "n": unique(n) });
        let opts = opts.with_args(args.as_object().cloned());
        let run = desk.db.run_playbook("playbooks/p", opts).await;
        run.expect("run").execution
    };

    give("one", true);
    for (folder, evidence, text, reason, tier) in [
        ("one", true, "first", NotApproved, "tool-derived"),
        ("two", true, "second", Changed, "tool-derived"),
        ("two", false, "second", Changed, "llm"),
    ] {
        give(folder, evidence);
        let shown = desk.permission_of(SCOPE).await;
        assert_eq!((shown.allowed, shown.reason), (false, Some(reason)));
        let real = tmp.path().join(folder).canonicalize().unwrap();
        let info = shown.folder.expect("a folder");
        assert_eq!(
            (info.path.as_str(), info.evidence),
            (real.to_str().unwrap(), evidence)
        );
        let refused = run("refused", agents()).await;
        assert!(!refused.success(), "{refused:?}");

        let on =
            desk.db
                .set_playbook_permission("playbooks/p", SCOPE, true, shown.review.as_deref());
        on.await.expect("turn on");
        let ran = run("read", agents()).await;
        assert!(ran.success(), "{ran:?}");
        assert_eq!(ran.output["text"], text, "{ran:?}");
        assert_eq!(ran.output["seen"], u64::from(evidence), "{ran:?}");
        let id = ran.output["id"].as_str().expect("an id");
        let card = desk.db.belief_card(id).await.expect("a card");
        let card = serde_json::to_value(card).unwrap();
        assert_eq!(card["entrenchment"], tier, "{folder}, evidence {evidence}");
    }
    let human = run("human", gecko_runtime::RunOpts::cli(true)).await;
    let failure = format!("{human:?}");
    assert!(
        !human.success() && failure.contains("run as human uses no folder"),
        "{failure}"
    );
}

/// catches: a sample that does not run as it ships.
#[tokio::test(flavor = "multi_thread")]
async fn the_sample_that_reads_a_folder_runs() {
    const SAMPLE: &str = "playbooks/read_folder";
    let name = unique("gecko_pb_sample_files");
    let _cleanup = Cleanup(name.clone());
    let desk = Desk::new(&name);
    let notes = desk.dir.path().join("notes");
    std::fs::create_dir_all(notes.join("2026")).unwrap();
    std::fs::write(notes.join("2026/n.md"), "a note").unwrap();
    let config = format!("[folder.notes]\npath = {notes:?}\n");
    std::fs::write(desk.dir.path().join("gecko.toml"), config).unwrap();
    let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sample-bundle");
    desk.db.sync_okf(&bundle).await.expect("sync");
    let shown = desk.db.playbook(SAMPLE).await.expect("open").permissions;
    let review = shown[0].review.as_deref();
    let on = desk
        .db
        .set_playbook_permission(SAMPLE, "files:notes", true, review);
    on.await.expect("turn on");
    for (args, at, want) in [
        (serde_json::json!({}), "/entries/0/name", "2026"),
        (
            serde_json::json!({ "list": "2026" }),
            "/entries/0/name",
            "n.md",
        ),
        (
            serde_json::json!({ "read": "2026/n.md" }),
            "/text",
            "a note",
        ),
    ] {
        let opts = agents().with_args(args.as_object().cloned());
        let run = desk.db.run_playbook(SAMPLE, opts).await.expect("run");
        let output = &run.execution.output;
        assert_eq!(output.pointer(at), Some(&want.into()), "{args}: {run:?}");
    }
}

/// catches: a guess of a model, a redirect or an error page that becomes a tool's fact, by
/// the call itself or by a later run that cites it; a fact that does not.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_is_evidence_only_where_the_owner_says() {
    const CITES: &str = "http.get(\"web\");\n\
         const seen = mem.observations().filter((o) => o.extension === \"http\").map((o) => o.id);\n\
         ({ seen: seen.length, id: mem.assert(\"The answer says \" + gecko.args.n, seen).id })";
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_http_ev");
    let _cleanup = Cleanup(name.clone());
    let desk = Desk::new(&name);
    desk.db
        .sync_okf(&write_bundle(
            tmp.path(),
            "rig",
            &[(
                "p",
                "scopes: [http:web, mem:assert, mem:observations]\n",
                CITES,
            )],
        ))
        .await
        .expect("sync");
    for (n, (status, evidence, tier)) in [
        (200, true, "tool-derived"),
        (200, false, "llm"),
        (302, true, "llm"),
        (404, true, "llm"),
    ]
    .into_iter()
    .enumerate()
    {
        let web = Web::start(status);
        desk.connect(&web, &format!("evidence = {evidence}"));
        let review = desk.permission().await.review;
        desk.turn(true, review.as_deref()).await.expect("turn on");
        let args = serde_json::json!({ "n": unique(&format!("n{n}")), });
        let run = desk
            .db
            .run_playbook("playbooks/p", agents().with_args(args.as_object().cloned()))
            .await
            .expect("run");
        assert!(run.execution.success(), "{run:?}");
        let output = run.execution.output;
        assert_eq!(
            output["seen"],
            u64::from(tier != "llm"),
            "{status} {output}"
        );
        let id = output["id"].as_str().expect("an id");
        let card = desk.db.belief_card(id).await.expect("a card");
        let card = serde_json::to_value(card).unwrap();
        assert_eq!(card["entrenchment"], tier, "{status}, evidence {evidence}");
    }
}

/// Runs `playbooks/p` of `db`, which asserts a belief, and checks that the outcome names
/// exactly `off` and that the run's page shows the belief; the run's id.
async fn recorded_run(db: &Database, off: &[&str]) -> String {
    let run = db.run_playbook("playbooks/p", agents()).await.expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(run.revoked_scopes, off, "{run:?}");
    let page = db.run_detail(&run.run_id).await.expect("a page");
    assert_eq!(page.run.beliefs.items.len(), 1, "{page:?}");
    run.run_id
}

/// The `revoked_scopes` that the page of run `id` sends, or `None` when it sends no such key.
async fn sent_scopes(db: &Database, id: &str) -> Option<Json> {
    let page = db.run_detail(id).await.expect("a page");
    let sent = serde_json::to_value(&page.run).unwrap();
    sent.get("revoked_scopes").cloned()
}

const ASSERTS: &str = "mem.assert(\"a claim\", [])";

/// catches: a run whose page never names what was off, or names every scope the playbook
/// declares, or only a person's switches, or the switches as they are now.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_page_keeps_the_scopes_that_were_off() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_page");
    let _cleanup = Cleanup(name.clone());
    let desk = Desk::new(&name);
    let scopes = "scopes: [mem:observe, mem:assert, http:web]\n";
    let bundle = write_bundle(tmp.path(), "rig", &[("p", scopes, ASSERTS)]);
    desk.db.sync_okf(&bundle).await.expect("sync");
    desk.connect_to(1, "");
    let observe = async |on: bool| {
        desk.db
            .set_playbook_permission("playbooks/p", "mem:observe", on, None)
            .await
            .expect("switch");
    };

    observe(false).await;
    let run = recorded_run(&desk.db, &["http:web", "mem:observe"]).await;
    let both = Some(serde_json::json!(["http:web", "mem:observe"]));
    assert_eq!(sent_scopes(&desk.db, &run).await, both);

    observe(true).await;
    assert_eq!(sent_scopes(&desk.db, &run).await, both, "it is history");
}

/// catches: an upgrade that makes a run with a scope off lose its beliefs, or loses the
/// pages of runs, on a database made before the record, and a remedy that does not work.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_cannot_record_what_was_off_still_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_pb_off_unkept");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    let scopes = "scopes: [mem:assert, mem:recall]\n";
    let bundle = write_bundle(tmp.path(), "rig", &[("p", scopes, ASSERTS)]);
    db.sync_okf(&bundle).await.expect("sync");
    db.set_playbook_permission("playbooks/p", "mem:recall", false, None)
        .await
        .expect("turn off");
    shared()
        .router(&name)
        .apply_schema("undefine owns run-scope-off from doc-run; run-scope-off;")
        .await
        .expect("take the attribute away");

    let before = recorded_run(&db, &["mem:recall"]).await;
    assert_eq!(sent_scopes(&db, &before).await, None);

    db.schema_init(None).await.expect("add the attribute");
    let after = recorded_run(&db, &["mem:recall"]).await;
    let kept = Some(serde_json::json!(["mem:recall"]));
    assert_eq!(sent_scopes(&db, &after).await, kept);
    assert_eq!(sent_scopes(&db, &before).await, None);
}
