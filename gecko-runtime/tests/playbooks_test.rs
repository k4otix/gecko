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
use gecko_engine::db::{CORE_SCHEMA, run_graph_writes};
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    ConnectionOpts, Database, GeckoConfig, GeckoRuntime, NON_BLANK, PlaybookListOpts,
    PlaybookListOutcome, PlaybookTimeout, QueryOpts, QueryPayload, RuntimeError,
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

fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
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
        .run_playbook("t/blank_first", None)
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
            db.run_playbook(&id, None).await,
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

/// `CORE_SCHEMA` without `retired-at`, `timeout-ms` and `okf-status`: a database
/// synced before they existed.
fn legacy_schema() -> String {
    let gone = ["retired-at", "timeout-ms", "okf-status"];
    let schema: String = CORE_SCHEMA
        .lines()
        .filter(|l| {
            let l = l.trim_start();
            !gone.iter().any(|a| {
                l.starts_with(&format!("attribute {a} ")) || l.starts_with(&format!("owns {a} "))
            })
        })
        .collect::<Vec<_>>()
        .join("\n");
    for a in gone {
        assert!(!schema.contains(a), "the legacy schema still names {a}");
    }
    schema
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_on_a_schema_without_the_newer_attributes() {
    let name = unique("gecko_pb_legacy");
    let _cleanup = Cleanup(name.clone());
    let mut router = shared().router(&name);
    router
        .apply_schema(&legacy_schema())
        .await
        .expect("legacy schema");
    insert_concept(&name, "playbooks/legacy", &["1"]).await;

    let db = runtime().database(&name);
    let out = db.playbook_list(page(None, 50, None)).await.expect("list");
    assert_eq!(listed_ids(&out), ["playbooks/legacy"]);
    assert_eq!(out.playbooks[0].timeout, PlaybookTimeout::Default);
    assert_eq!(out.playbooks[0].okf_status, None);
    let detail = db.playbook("playbooks/legacy").await.expect("open");
    assert_eq!(detail.playbook.timeout, PlaybookTimeout::Default);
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
