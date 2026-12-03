//! Playbook discovery over a live TypeDB (`localhost:1729`): the query shapes the
//! listing relies on, and the listing and detail reads against what `run` accepts.
//! Each test uses a throwaway database; the real `gecko` database is never reached.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::run_graph_writes;
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    ConnectionOpts, Database, GeckoConfig, GeckoRuntime, NON_BLANK, QueryOpts, QueryPayload,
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
