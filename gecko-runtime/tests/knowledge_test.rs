//! Knowledge and schema reads over a live TypeDB (`localhost:1729`): bundles,
//! concepts and the schema text. Each test uses a
//! throwaway database; the real `gecko` database is never reached.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::{CORE_SCHEMA, RouterGraphStore, run_graph_writes};
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    ActorName, BundleInfo, CitationTarget, ConceptDetail, ConceptLink, ConceptListOpts,
    ConceptListOutcome, ConnectionOpts, Database, GeckoConfig, GeckoRuntime, MAX_CONCEPT_EDGES,
    MAX_CONCEPT_PAGE, PlaybookTimeout, RuntimeError, TrustTierFilter,
};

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

/// Inserts a concept with `id`.
async fn insert_concept(db: &str, id: &str) {
    raw_write(
        db,
        "given $id: string; insert $c isa concept, has concept-id == $id;",
        &["id"],
        vec![id.into()],
    )
    .await;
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

/// Stamps `retired-at` on the concept `id`.
async fn retire(db: &str, id: &str) {
    raw_write(
        db,
        "given $id: string; match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has retired-at 2026-01-01T00:00:00;",
        &["id"],
        vec![id.into()],
    )
    .await;
}

/// Writes an OKF bundle `name` under `dir` with a root `index.md` declaring its
/// metadata and one concept per entry of `concepts`, and returns its root.
fn write_bundle(dir: &Path, name: &str, concepts: &[&str]) -> PathBuf {
    let okf = dir.join(name);
    std::fs::create_dir_all(okf.join("notes")).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        serde_json::json!({ "name": name }).to_string(),
    )
    .unwrap();
    std::fs::write(
        okf.join("index.md"),
        format!(
            "---\nokf_version: \"0.3\"\ntitle: {name} title\ndescription: {name} description\n\
             license: CC-BY-4.0\n---\n\n# {name}\n"
        ),
    )
    .unwrap();
    for concept in concepts {
        std::fs::write(
            okf.join("notes").join(format!("{concept}.md")),
            format!("---\ntype: note\ntitle: {concept}\n---\n\n# {concept}\n"),
        )
        .unwrap();
    }
    okf
}

fn find<'a>(bundles: &'a [BundleInfo], name: &str) -> &'a BundleInfo {
    bundles
        .iter()
        .find(|b| b.name == name)
        .unwrap_or_else(|| panic!("no bundle {name} in {bundles:?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn bundles_lists_metadata_and_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_kn_bundles");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema init");
    let a = write_bundle(tmp.path(), "kb_a", &["one", "two", "three"]);
    db.sync_okf(&a).await.expect("sync kb_a");
    retire(&name, "notes/two").await;
    db.sync_okf(&write_bundle(tmp.path(), "kb_b", &["four"]))
        .await
        .expect("sync kb_b");

    let out = db.bundles().await.expect("bundles");
    assert_eq!(out.database, name);
    let names: Vec<&str> = out.bundles.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["kb_a", "kb_b"]);
    let kb_a = find(&out.bundles, "kb_a");
    assert_eq!(
        (kb_a.live_concepts, kb_a.retired_concepts),
        (2, 1),
        "{kb_a:?}"
    );
    assert_eq!(kb_a.title.as_deref(), Some("kb_a title"));
    assert_eq!(kb_a.description.as_deref(), Some("kb_a description"));
    assert_eq!(kb_a.okf_version.as_deref(), Some("0.3"));
    assert_eq!(kb_a.okf_license.as_deref(), Some("CC-BY-4.0"));
    assert!(kb_a.synced_at.is_some(), "{kb_a:?}");
    let canonical = a.canonicalize().unwrap();
    assert_eq!(kb_a.path.as_deref(), canonical.to_str());
    let kb_b = find(&out.bundles, "kb_b");
    assert_eq!(
        (kb_b.live_concepts, kb_b.retired_concepts),
        (1, 0),
        "{kb_b:?}"
    );
}

/// A bundle and one contained concept with no OKF fields, raw-inserted into a database
/// holding the core schema and an empty ledger.
async fn raw_rig(prefix: &str) -> (String, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let mut router = shared().router(&name);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(gecko_ledger::SCHEMA)
        .await
        .expect("ledger schema");
    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("a handle"));
    let ledger = gecko_ledger::Ledger::new(Arc::new(store), None);
    ledger.init().await.expect("the head");
    insert_concept(&name, "notes/x").await;
    contain(&name, "raw", "notes/x").await;
    (name, cleanup)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_raw_bundle_lists_without_metadata() {
    let (name, _cleanup) = raw_rig("gecko_kn_raw_bundle").await;
    let out = runtime().database(&name).bundles().await.expect("bundles");
    assert_eq!(out.bundles.len(), 1, "{out:?}");
    let raw = &out.bundles[0];
    assert_eq!(raw.name, "raw");
    assert_eq!(
        (raw.okf_version.as_deref(), raw.okf_license.as_deref()),
        (None, None)
    );
    assert_eq!((raw.live_concepts, raw.retired_concepts), (1, 0));
    assert_eq!(raw.synced_at, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_with_no_concepts_counts_zero() {
    let name = unique("gecko_kn_empty");
    let _cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("schema");
    raw_write(
        &name,
        "insert $b isa bundle, has bundle-name \"empty\";",
        &[],
        vec![],
    )
    .await;
    let out = runtime().database(&name).bundles().await.expect("bundles");
    assert_eq!(out.bundles.len(), 1, "{out:?}");
    assert_eq!(
        (
            out.bundles[0].live_concepts,
            out.bundles[0].retired_concepts
        ),
        (0, 0)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_text_has_the_docs() {
    let name = unique("gecko_kn_schema");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema init");
    let out = db.schema_text().await.expect("schema");
    assert_eq!(out.database, name);
    assert!(out.schema.contains("entity concept"), "{}", out.schema);
    assert!(out.schema.contains("@doc("), "{}", out.schema);
}

/// Adds one `code-block` holding `code` to the concept `id`.
async fn add_code(db: &str, id: &str, code: &str) {
    raw_write(
        db,
        "given $id: string, $code: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has code-block == $code;",
        &["id", "code"],
        vec![id.into(), code.into()],
    )
    .await;
}

/// One concept file of a rig bundle: its path under the bundle root, its extra
/// frontmatter lines, and its body after the heading.
type ConceptFile<'a> = (&'a str, String, String);

/// Writes an OKF bundle `name` under `dir` holding `files`, and returns its root.
fn write_files(dir: &Path, name: &str, files: &[ConceptFile]) -> PathBuf {
    let okf = dir.join(name);
    std::fs::create_dir_all(&okf).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        serde_json::json!({ "name": name }).to_string(),
    )
    .unwrap();
    for (path, extra, body) in files {
        let file = okf.join(format!("{path}.md"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(
            file,
            format!("---\ntitle: {path}\n{extra}---\n\n# {path}\n\n{body}\n"),
        )
        .unwrap();
    }
    okf
}

/// The 1 MiB body of `notes/big`.
const BIG: usize = 1 << 20;

/// Every concept of the rig, in `concept_id` order.
const ALL: [&str; 13] = [
    "notes/big",
    "notes/human",
    "notes/machine",
    "notes/multi",
    "notes/other",
    "notes/plain",
    "notes/stable",
    "notes/weird",
    "playbooks/run",
    "raw/blank",
    "raw/retired",
    "raw/sentinel",
    "raw/unverified",
];

/// A database holding the concepts of [`ALL`]: synced bundles `kb_a` and `kb_b` for
/// the frontmatter-driven values, raw writes for what a sync cannot produce.
async fn concept_rig(prefix: &str) -> (tempfile::TempDir, String, Cleanup, Database) {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema init");
    let note = |extra: &str| format!("type: note\n{extra}");
    let kb_a: Vec<ConceptFile> = vec![
        (
            "notes/human",
            note(
                "verified:\n  - by: human:alice\n    at: 2026-01-01T00:00:00Z\n\
                 status: draft\nstale_after: 2020-01-01T00:00:00Z\n",
            ),
            String::new(),
        ),
        (
            "notes/machine",
            note(
                "verified:\n  - by: agent:bot\n    at: 2026-01-01T00:00:00Z\n\
                 status: deprecated\nstale_after: 2099-01-01T00:00:00Z\n",
            ),
            String::new(),
        ),
        ("notes/plain", note(""), String::new()),
        ("notes/stable", note("status: stable\n"), String::new()),
        ("notes/multi", note("tags: [t1, t2, t3]\n"), String::new()),
        ("notes/big", note(""), "x".repeat(BIG)),
        (
            "notes/weird",
            note("tags: [\"a\\\"b\\\\c\"]\n"),
            String::new(),
        ),
        (
            "playbooks/run",
            "type: playbook\nengine: quickjs\n".to_string(),
            "```javascript\n({ ok: true })\n```".to_string(),
        ),
    ];
    db.sync_okf(&write_files(tmp.path(), "kb_a", &kb_a))
        .await
        .expect("sync kb_a");
    db.sync_okf(&write_files(
        tmp.path(),
        "kb_b",
        &[("notes/other", note(""), String::new())],
    ))
    .await
    .expect("sync kb_b");
    contain(&name, "kb_b", "notes/multi").await;
    add_code(&name, "notes/multi", "x = 1").await;
    add_code(&name, "notes/multi", "y = 2").await;
    insert_concept(&name, "raw/blank").await;
    add_code(&name, "raw/blank", "  \n\t").await;
    insert_concept(&name, "raw/unverified").await;
    raw_write(
        &name,
        "given $id: string, $tier: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has trust-tier == $tier;",
        &["id", "tier"],
        vec!["raw/unverified".into(), "unverified".into()],
    )
    .await;
    insert_concept(&name, "raw/sentinel").await;
    raw_write(
        &name,
        "given $id: string; match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has stale-after 1970-01-01T00:00:00;",
        &["id"],
        vec!["raw/sentinel".into()],
    )
    .await;
    insert_concept(&name, "raw/retired").await;
    retire(&name, "raw/retired").await;
    (tmp, name, cleanup, db)
}

/// The concept ids of `out`, asserting they come in `concept_id` order once each.
fn listed(out: &ConceptListOutcome) -> Vec<String> {
    let ids: Vec<String> = out.concepts.iter().map(|c| c.concept_id.clone()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted, "rows out of order or repeated");
    ids
}

/// The ids `opts` lists on `db`, in one page.
async fn ids_of(db: &Database, opts: ConceptListOpts) -> Vec<String> {
    let out = db.concept_list(opts).await.expect("concept list");
    assert!(!out.has_more, "{out:?}");
    listed(&out)
}

/// [`ALL`] without `except`.
fn all_but(except: &[&str]) -> Vec<String> {
    ALL.iter()
        .filter(|id| !except.contains(id))
        .map(|id| id.to_string())
        .collect()
}

fn just(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

fn tier(t: TrustTierFilter) -> ConceptListOpts {
    ConceptListOpts {
        trust_tier: Some(t),
        ..ConceptListOpts::default()
    }
}

fn status(s: &str) -> ConceptListOpts {
    ConceptListOpts {
        okf_status: Some(s.to_string()),
        ..ConceptListOpts::default()
    }
}

fn stale(s: bool) -> ConceptListOpts {
    ConceptListOpts {
        stale: Some(s),
        ..ConceptListOpts::default()
    }
}

fn has_program(p: bool) -> ConceptListOpts {
    ConceptListOpts {
        has_program: Some(p),
        ..ConceptListOpts::default()
    }
}

fn retired(r: bool) -> ConceptListOpts {
    ConceptListOpts {
        retired: Some(r),
        ..ConceptListOpts::default()
    }
}

fn tag(t: &str) -> ConceptListOpts {
    ConceptListOpts {
        tag: Some(t.to_string()),
        ..ConceptListOpts::default()
    }
}

fn bundle(b: &str) -> ConceptListOpts {
    ConceptListOpts {
        bundle: Some(b.to_string()),
        ..ConceptListOpts::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_follow_the_absence_rules() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_filters").await;
    assert_eq!(ids_of(&db, ConceptListOpts::default()).await, just(&ALL));
    assert_eq!(
        ids_of(&db, tier(TrustTierFilter::Unverified)).await,
        all_but(&["notes/human", "notes/machine"])
    );
    assert_eq!(
        ids_of(&db, tier(TrustTierFilter::MachineConfirmed)).await,
        just(&["notes/machine"])
    );
    assert_eq!(
        ids_of(&db, tier(TrustTierFilter::HumanReviewed)).await,
        just(&["notes/human"])
    );
    assert_eq!(
        ids_of(&db, status("stable")).await,
        all_but(&["notes/human", "notes/machine"])
    );
    assert_eq!(ids_of(&db, status("draft")).await, just(&["notes/human"]));
    assert_eq!(
        ids_of(&db, status("deprecated")).await,
        just(&["notes/machine"])
    );
    assert_eq!(
        ids_of(&db, stale(true)).await,
        just(&["notes/human", "raw/sentinel"])
    );
    assert_eq!(
        ids_of(&db, stale(false)).await,
        all_but(&["notes/human", "raw/sentinel"])
    );
    assert_eq!(
        ids_of(&db, has_program(true)).await,
        just(&["notes/multi", "playbooks/run"])
    );
    assert_eq!(
        ids_of(&db, has_program(false)).await,
        all_but(&["notes/multi", "playbooks/run"])
    );
    assert_eq!(ids_of(&db, retired(true)).await, just(&["raw/retired"]));
    assert_eq!(ids_of(&db, retired(false)).await, all_but(&["raw/retired"]));
    let by_type = ConceptListOpts {
        concept_type: Some("playbook".into()),
        ..ConceptListOpts::default()
    };
    assert_eq!(ids_of(&db, by_type).await, just(&["playbooks/run"]));

    let out = db.concept_list(ConceptListOpts::default()).await.unwrap();
    let row = |id: &str| {
        out.concepts
            .iter()
            .find(|c| c.concept_id == id)
            .unwrap_or_else(|| panic!("no row {id}"))
    };
    for (id, stale) in [
        ("notes/human", true),
        ("raw/sentinel", true),
        ("notes/machine", false),
        ("notes/plain", false),
    ] {
        assert_eq!(row(id).is_stale, stale, "{:?}", row(id));
    }
    assert_eq!(
        row("raw/sentinel").stale_after,
        Some(chrono::DateTime::UNIX_EPOCH)
    );
    assert_eq!(row("notes/plain").stale_after, None);
    assert_eq!(
        row("notes/human").trust_tier.as_deref(),
        Some("human-reviewed")
    );
    assert_eq!(row("notes/human").okf_status.as_deref(), Some("draft"));
    assert_eq!(row("notes/plain").trust_tier, None);
    assert_eq!(row("notes/plain").okf_status, None);
    assert_eq!(row("notes/plain").concept_type.as_deref(), Some("note"));
    assert_eq!(row("notes/plain").title.as_deref(), Some("notes/plain"));
    assert!(row("raw/retired").retired_at.is_some());
    assert_eq!(row("notes/plain").retired_at, None);
    assert!(row("playbooks/run").has_program && !row("raw/blank").has_program);
    assert_eq!(row("raw/blank").bundles, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_combine_and_page() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_page").await;
    let both = |b: &str, t: &str| ConceptListOpts {
        bundle: Some(b.into()),
        tag: Some(t.into()),
        ..ConceptListOpts::default()
    };
    assert_eq!(
        ids_of(&db, both("kb_a", "t1")).await,
        just(&["notes/multi"])
    );
    assert_eq!(
        ids_of(&db, both("kb_b", "t2")).await,
        just(&["notes/multi"])
    );
    assert_eq!(ids_of(&db, both("kb_b", "a\"b\\c")).await, just(&[]));
    assert_eq!(
        ids_of(&db, bundle("kb_b")).await,
        just(&["notes/multi", "notes/other"])
    );
    let live_programs = ConceptListOpts {
        bundle: Some("kb_a".into()),
        has_program: Some(true),
        retired: Some(false),
        trust_tier: Some(TrustTierFilter::Unverified),
        ..ConceptListOpts::default()
    };
    assert_eq!(
        ids_of(&db, live_programs).await,
        just(&["notes/multi", "playbooks/run"])
    );

    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let out = db
            .concept_list(ConceptListOpts {
                limit: NonZeroUsize::new(2),
                cursor: cursor.clone(),
                ..ConceptListOpts::default()
            })
            .await
            .expect("page");
        assert!(out.concepts.len() <= 2, "{out:?}");
        seen.extend(listed(&out));
        assert_eq!(out.has_more, out.next_cursor.is_some(), "{out:?}");
        match out.next_cursor {
            Some(next) => {
                assert_eq!(Some(&next), seen.last(), "the cursor is the last id");
                cursor = Some(next);
            }
            None => break,
        }
    }
    assert_eq!(seen, just(&ALL), "paging repeats or skips");

    match db
        .concept_list(ConceptListOpts {
            limit: NonZeroUsize::new(MAX_CONCEPT_PAGE + 1),
            ..ConceptListOpts::default()
        })
        .await
    {
        Err(RuntimeError::InvalidInput { field, .. }) => assert_eq!(field, "limit"),
        other => panic!("expected InvalidInput on limit, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_valued_fields_give_one_row() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_multi").await;
    let count = |out: &ConceptListOutcome| {
        out.concepts
            .iter()
            .filter(|c| c.concept_id == "notes/multi")
            .count()
    };
    let unfiltered = db.concept_list(ConceptListOpts::default()).await.unwrap();
    assert_eq!(count(&unfiltered), 1, "{unfiltered:?}");
    let row = unfiltered
        .concepts
        .iter()
        .find(|c| c.concept_id == "notes/multi")
        .unwrap();
    assert_eq!(row.bundles, just(&["kb_a", "kb_b"]));
    assert_eq!(row.tags, just(&["t1", "t2", "t3"]));
    assert!(row.has_program, "{row:?}");
    for opts in [
        bundle("kb_a"),
        bundle("kb_b"),
        tag("t1"),
        tag("t2"),
        tag("t3"),
        has_program(true),
        tier(TrustTierFilter::Unverified),
        status("stable"),
        stale(false),
        retired(false),
    ] {
        let out = db.concept_list(opts.clone()).await.unwrap();
        assert_eq!(count(&out), 1, "{opts:?}: {out:?}");
        listed(&out);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn list_rows_carry_no_body_or_code() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_nobody").await;
    let out = db.concept_list(ConceptListOpts::default()).await.unwrap();
    let page = serde_json::to_value(&out).unwrap();
    let rows = page["concepts"].as_array().expect("concepts");
    assert_eq!(rows.len(), ALL.len());
    for row in rows {
        let row = row.as_object().expect("row object");
        for key in ["body", "code_blocks", "code"] {
            assert!(!row.contains_key(key), "row carries {key}: {row:?}");
        }
    }
    let big = rows
        .iter()
        .find(|r| r["concept_id"] == "notes/big")
        .expect("big row");
    let size = serde_json::to_string(big).unwrap().len();
    assert!(size < 4096, "the 1 MiB concept's row is {size} bytes");
}

#[tokio::test(flavor = "multi_thread")]
async fn filter_values_are_parameters() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_params").await;
    assert_eq!(ids_of(&db, tag("a\"b\\c")).await, just(&["notes/weird"]));
    assert_eq!(ids_of(&db, tag("x\" or true")).await, just(&[]));
    assert_eq!(ids_of(&db, bundle("kb_a\" or true")).await, just(&[]));
    assert_eq!(ids_of(&db, status("stable\"; }; ")).await, just(&[]));
    let typed = ConceptListOpts {
        concept_type: Some("note\\".into()),
        ..ConceptListOpts::default()
    };
    assert_eq!(ids_of(&db, typed).await, just(&[]));
    let out = db.concept_list(tag("a\"b\\c")).await.unwrap();
    assert_eq!(out.concepts[0].tags, just(&["a\"b\\c"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn entity_type_names_the_exact_type() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_etype").await;
    let out = db.concept_list(ConceptListOpts::default()).await.unwrap();
    let types: BTreeSet<&str> = out
        .concepts
        .iter()
        .map(|c| c.entity_type.as_str())
        .collect();
    assert_eq!(types, BTreeSet::from(["concept"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_concept_without_okf_fields_lists_by_the_absence_rules() {
    let (name, _cleanup) = raw_rig("gecko_kn_list_bare").await;
    raw_write(
        &name,
        "given $id: string; match $c isa concept, has concept-id == $id; \
         insert $c has tag \"alpha\", has concept-type \"playbook\";",
        &["id"],
        vec!["notes/x".into()],
    )
    .await;
    let db = runtime().database(&name);
    let x = just(&["notes/x"]);
    assert_eq!(ids_of(&db, ConceptListOpts::default()).await, x);
    assert_eq!(ids_of(&db, tag("alpha")).await, x);
    assert_eq!(ids_of(&db, tag("beta")).await, just(&[]));
    let by_type = |t: &str| ConceptListOpts {
        concept_type: Some(t.to_string()),
        ..ConceptListOpts::default()
    };
    assert_eq!(ids_of(&db, by_type("playbook")).await, x);
    assert_eq!(ids_of(&db, by_type("other")).await, just(&[]));
    assert_eq!(ids_of(&db, tier(TrustTierFilter::Unverified)).await, x);
    assert_eq!(
        ids_of(&db, tier(TrustTierFilter::HumanReviewed)).await,
        just(&[])
    );
    assert_eq!(ids_of(&db, status("stable")).await, x);
    assert_eq!(ids_of(&db, status("draft")).await, just(&[]));
    assert_eq!(ids_of(&db, stale(false)).await, x);
    assert_eq!(ids_of(&db, stale(true)).await, just(&[]));
    let out = db.concept_list(ConceptListOpts::default()).await.unwrap();
    let row = &out.concepts[0];
    assert_eq!(row.bundles, just(&["raw"]));
    assert_eq!(
        (
            row.trust_tier.as_deref(),
            row.okf_status.as_deref(),
            row.stale_after
        ),
        (None, None, None)
    );
    assert!(!row.is_stale && !row.has_program, "{row:?}");
}

/// Every id `opts` lists, paged one row at a time, asserting no page repeats or skips.
async fn paged_by_one(db: &Database, opts: ConceptListOpts) -> Vec<String> {
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let out = db
            .concept_list(ConceptListOpts {
                limit: NonZeroUsize::new(1),
                cursor: cursor.clone(),
                ..opts.clone()
            })
            .await
            .expect("page");
        assert!(out.concepts.len() <= 1, "{out:?}");
        seen.extend(listed(&out));
        assert_eq!(out.has_more, out.next_cursor.is_some(), "{out:?}");
        match out.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let mut once = seen.clone();
    once.sort();
    once.dedup();
    assert_eq!(seen, once, "paging repeats or reorders");
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn filtered_paging_visits_exactly_the_filtered_set() {
    let (_tmp, _name, _cleanup, db) = concept_rig("gecko_kn_fpage").await;
    let kb_a = all_but(&[
        "notes/other",
        "raw/blank",
        "raw/retired",
        "raw/sentinel",
        "raw/unverified",
    ]);
    assert_eq!(paged_by_one(&db, bundle("kb_a")).await, kb_a);
    let unverified_in_kb_a = ConceptListOpts {
        trust_tier: Some(TrustTierFilter::Unverified),
        ..bundle("kb_a")
    };
    let expected: Vec<String> = kb_a
        .iter()
        .filter(|id| !["notes/human", "notes/machine"].contains(&id.as_str()))
        .cloned()
        .collect();
    assert_eq!(paged_by_one(&db, unverified_in_kb_a).await, expected);
    assert_eq!(
        paged_by_one(&db, has_program(false)).await,
        all_but(&["notes/multi", "playbooks/run"])
    );
}

/// Sets the `metadata-json` of the concept `id` to `json`.
async fn set_metadata(db: &str, id: &str, json: &str) {
    raw_write(
        db,
        "given $id: string, $m: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has metadata-json == $m;",
        &["id", "m"],
        vec![id.into(), json.into()],
    )
    .await;
}

/// The frontmatter of `kb/full`: every section the detail reads.
const FULL: &str = "type: guide
generated: { by: tool/1.0, at: \"2026-11-01T00:00:00Z\" }
verified:
  - by: tool/1.0
    at: 2026-11-02T00:00:00Z
  - by: human:alice
    at: 2026-11-03T00:00:00Z
status: deprecated
superseded_by: /kb/new.md
sources:
  - id: ga4
    resource: https://example.com/schema
    title: GA4 schema
    author: \"team:ga4\"
    usage_count: 5000
    last_modified: \"2026-05-30T00:00:00Z\"
    usage_window: { from: \"2026-06-01T00:00:00Z\", to: \"2026-06-30T00:00:00Z\" }
  - id: other
    resource: /kb/other.md
resource: https://example.com/full
engine: quickjs
scopes: [mem:recall, mem:assert]
timeout-ms: 5000
owner: team-x
";

/// The program of `kb/full`, as its fence holds it.
const FULL_PROGRAM: &str = "({ ok: true })";

/// A database holding bundle `kb`: the root concept `kb`, `kb/full` with every
/// section, `kb/new` that replaces it and `kb/other` it links to and cites; then,
/// raw-written, a blank second code block and a `synced-at` (sync stamps only the
/// bundle's) on `kb/full`, and `kb/badmeta` and
/// `kb/arraymeta` whose `metadata-json` is not a JSON object.
async fn detail_rig(prefix: &str) -> (tempfile::TempDir, String, Cleanup, Database) {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema init");
    let files: Vec<ConceptFile> = vec![
        ("kb", "type: index\n".to_string(), String::new()),
        (
            "kb/full",
            FULL.to_string(),
            format!(
                "A claim.[^ga4] See [the other](other.md).\n\n\
                 ```javascript\n{FULL_PROGRAM}\n```\n\n[^ga4]: The GA4 schema."
            ),
        ),
        ("kb/new", "type: note\n".to_string(), String::new()),
        ("kb/other", "type: note\n".to_string(), String::new()),
    ];
    db.sync_okf(&write_files(tmp.path(), "kb", &files))
        .await
        .expect("sync kb");
    add_code(&name, "kb/full", "   ").await;
    raw_write(
        &name,
        "given $id: string; match $c isa concept, has concept-id $cid; $cid == $id; \
         insert $c has synced-at 2026-02-02T00:00:00;",
        &["id"],
        vec!["kb/full".into()],
    )
    .await;
    insert_concept(&name, "kb/badmeta").await;
    set_metadata(&name, "kb/badmeta", "not json").await;
    insert_concept(&name, "kb/arraymeta").await;
    set_metadata(&name, "kb/arraymeta", "[1,2]").await;
    (tmp, name, cleanup, db)
}

/// Asserts no inbound list of `d` was cut.
fn whole(d: &ConceptDetail) {
    assert!(
        !(d.links_in_truncated
            || d.cited_by_truncated
            || d.children_truncated
            || d.supersedes_truncated),
        "{d:?}"
    );
}

fn at(s: &str) -> chrono::DateTime<chrono::Utc> {
    s.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn concept_returns_every_section() {
    let (_tmp, name, _cleanup, db) = detail_rig("gecko_kn_detail").await;
    let full: ConceptDetail = db.concept("kb/full").await.expect("kb/full");
    assert_eq!(full.database, name);
    assert_eq!(full.actor, "system");
    assert_eq!(full.row.concept_id, "kb/full");
    assert_eq!(full.row.entity_type, "concept");
    assert_eq!(full.row.concept_type.as_deref(), Some("guide"));
    assert_eq!(full.row.bundles, just(&["kb"]));
    assert_eq!(full.row.okf_status.as_deref(), Some("deprecated"));
    assert_eq!(full.row.trust_tier.as_deref(), Some("human-reviewed"));
    assert!(full.row.has_program && full.row.retired_at.is_none());
    assert!(
        full.body.as_deref().unwrap().contains("A claim."),
        "{full:?}"
    );
    let mut blocks = vec!["   ".to_string(), FULL_PROGRAM.to_string()];
    blocks.sort();
    assert_eq!(full.code_blocks, blocks);
    assert_eq!(full.program.as_deref(), Some(FULL_PROGRAM));
    assert_eq!(full.engine.as_deref(), Some("quickjs"));
    assert_eq!(full.scopes, just(&["mem:assert", "mem:recall"]));
    assert_eq!(
        full.resource_uri.as_deref(),
        Some("https://example.com/full")
    );
    assert_eq!(full.timestamp, Some(at("2026-11-01T00:00:00Z")));
    assert_eq!(full.synced_at, Some(at("2026-02-02T00:00:00Z")));
    assert!(full.file_hash.is_some(), "{full:?}");
    assert_eq!(full.generated_by.as_deref(), Some("tool/1.0"));
    assert_eq!(full.timeout, PlaybookTimeout::Valid(5000));
    let metadata = full.metadata.as_ref().expect("metadata object");
    assert_eq!(metadata.get("owner"), Some(&serde_json::json!("team-x")));
    assert_eq!(full.metadata_raw, None);
    let verified: Vec<(&str, chrono::DateTime<chrono::Utc>)> = full
        .verifications
        .iter()
        .map(|v| (v.verified_by.as_str(), v.verified_at))
        .collect();
    assert_eq!(
        verified,
        [
            ("tool/1.0", at("2026-11-02T00:00:00Z")),
            ("human:alice", at("2026-11-03T00:00:00Z"))
        ]
    );
    assert_eq!(full.superseded_by, just(&["kb/new"]));
    assert!(full.supersedes.is_empty(), "{full:?}");

    assert_eq!(full.citations.len(), 2, "{:?}", full.citations);
    let to_other = &full.citations[0];
    assert_eq!(to_other.target, CitationTarget::Concept("kb/other".into()));
    assert_eq!(to_other.source_id.as_deref(), Some("other"));
    let ga4 = &full.citations[1];
    assert_eq!(
        ga4.target,
        CitationTarget::External("https://example.com/schema".into())
    );
    assert_eq!(ga4.source_id.as_deref(), Some("ga4"));
    assert_eq!(ga4.source_title.as_deref(), Some("GA4 schema"));
    assert_eq!(ga4.source_author.as_deref(), Some("team:ga4"));
    assert_eq!(ga4.usage_count, Some(5000));
    assert_eq!(ga4.source_last_modified, Some(at("2026-05-30T00:00:00Z")));
    assert_eq!(ga4.usage_window_from, Some(at("2026-06-01T00:00:00Z")));
    assert_eq!(ga4.usage_window_to, Some(at("2026-06-30T00:00:00Z")));
    assert!(full.cited_by.is_empty(), "{full:?}");
    assert_eq!(
        full.links_out,
        [ConceptLink {
            concept_id: "kb/other".into(),
            link_text: Some("the other".into())
        }]
    );
    assert!(full.links_in.is_empty(), "{full:?}");
    assert_eq!(full.parents, just(&["kb"]));
    assert!(full.children.is_empty(), "{full:?}");
    whole(&full);

    let new = db.concept("kb/new").await.expect("kb/new");
    assert_eq!(new.supersedes, just(&["kb/full"]));
    assert!(
        new.superseded_by.is_empty() && new.program.is_none(),
        "{new:?}"
    );
    assert!(
        new.code_blocks.is_empty() && new.verifications.is_empty(),
        "{new:?}"
    );
    whole(&new);
    let other = db.concept("kb/other").await.expect("kb/other");
    whole(&other);
    assert_eq!(other.cited_by, just(&["kb/full"]));
    assert_eq!(
        other.links_in,
        [ConceptLink {
            concept_id: "kb/full".into(),
            link_text: Some("the other".into())
        }]
    );
    assert_eq!(other.timeout, PlaybookTimeout::Default);
    let root = db.concept("kb").await.expect("kb");
    assert!(root.children.contains(&"kb/full".to_string()), "{root:?}");
    let mut sorted = root.children.clone();
    sorted.sort();
    assert_eq!(root.children, sorted);
    assert!(root.parents.is_empty(), "{root:?}");
    whole(&root);

    let page = serde_json::to_value(&full).unwrap();
    assert_eq!(page["timeout_ms"], 5000, "{page}");
    assert_eq!(page["concept_id"], "kb/full", "{page}");
    assert_eq!(
        page["citations"][0]["target"],
        serde_json::json!({ "concept": "kb/other" })
    );
    assert_eq!(
        page["citations"][1]["target"],
        serde_json::json!({ "external": "https://example.com/schema" })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_falls_back_to_raw() {
    let (_tmp, _name, _cleanup, db) = detail_rig("gecko_kn_meta").await;
    for (id, raw) in [("kb/badmeta", "not json"), ("kb/arraymeta", "[1,2]")] {
        let detail = db.concept(id).await.expect(id);
        assert_eq!(detail.metadata, None, "{id}");
        assert_eq!(detail.metadata_raw.as_deref(), Some(raw), "{id}");
        let page = serde_json::to_value(&detail).unwrap();
        assert!(page.get("metadata").is_none(), "{page}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retired_concept_is_returned() {
    let (name, _cleanup) = raw_rig("gecko_kn_retired").await;
    retire(&name, "notes/x").await;
    let detail = runtime()
        .database(&name)
        .concept("notes/x")
        .await
        .expect("a retired concept");
    assert!(detail.row.retired_at.is_some(), "{detail:?}");
    assert_eq!(detail.row.bundles, just(&["raw"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_or_blank_id_is_refused() {
    let (name, _cleanup) = raw_rig("gecko_kn_unknown").await;
    let db = runtime().database(&name);
    match db.concept("notes/nope").await {
        Err(RuntimeError::NotFound { resource, id, .. }) => {
            assert_eq!((resource.as_str(), id.as_str()), ("concept", "notes/nope"))
        }
        other => panic!("expected NotFound, got {other:?}"),
    }
    for blank in ["", "  "] {
        match db.concept(blank).await {
            Err(RuntimeError::InvalidInput { field, .. }) => assert_eq!(field, "id"),
            other => panic!("expected InvalidInput on id, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_concept_without_okf_fields_reads_its_external_citation() {
    let (name, _cleanup) = raw_rig("gecko_kn_detail_bare").await;
    raw_write(
        &name,
        "insert $e isa external-resource, has target-url \"https://example.com/x\";",
        &[],
        vec![],
    )
    .await;
    raw_write(
        &name,
        "given $id: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
               $e isa external-resource, has target-url \"https://example.com/x\"; \
         insert (citing-concept: $c, cited-resource: $e) isa citation, has link-text \"X\";",
        &["id"],
        vec!["notes/x".into()],
    )
    .await;
    let detail = runtime()
        .database(&name)
        .concept("notes/x")
        .await
        .expect("a concept without OKF fields");
    assert_eq!(detail.citations.len(), 1, "{detail:?}");
    let citation = &detail.citations[0];
    assert_eq!(
        citation.target,
        CitationTarget::External("https://example.com/x".into())
    );
    assert_eq!(citation.link_text.as_deref(), Some("X"));
    assert_eq!(citation.source_id, None);
    assert!(detail.cited_by.is_empty(), "{detail:?}");
    assert!(detail.verifications.is_empty(), "{detail:?}");
    assert!(
        detail.superseded_by.is_empty() && detail.supersedes.is_empty(),
        "{detail:?}"
    );
    assert_eq!(detail.generated_by, None);
}

/// A `source-link` from the belief `belief` to the concept `concept`.
async fn source_link(db: &str, belief: &str, concept: &str) {
    raw_write(
        db,
        "given $bid: string, $cid: string; \
         match $b isa belief, has concept-id $b_id; $b_id == $bid; \
               $c isa concept, has concept-id $c_id; $c_id == $cid; \
         insert source-link (memory: $b, origin: $c);",
        &["bid", "cid"],
        vec![belief.into(), concept.into()],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concept_lists_its_linked_belief() {
    let (_tmp, name, _cleanup, db) = concept_rig("gecko_kn_linked").await;
    let session = db.mem_session(gecko_runtime::Surface::Http);
    let asserted = session
        .assert(gecko_runtime::AssertOpts {
            draft: gecko_runtime::BeliefDraft {
                text: "plain is plain".into(),
                method: Some(gecko_runtime::Method::HumanAssertion),
                ..Default::default()
            },
            proceed: false,
            replaces: None,
            source: gecko_runtime::ProvenanceSource::Manual,
        })
        .await
        .expect("assert");
    let gecko_runtime::AssertOutcome::Written { id: belief, .. } = asserted else {
        panic!("{asserted:?}");
    };
    source_link(&name, &belief, "notes/plain").await;

    let detail = db.concept("notes/plain").await.expect("notes/plain");
    let linked: Vec<(&str, Vec<&str>)> = detail
        .linked_beliefs
        .iter()
        .map(|l| {
            (
                l.belief.id.as_str(),
                l.relations.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(linked, [(belief.as_str(), vec!["source-link"])]);
    assert_eq!(
        detail.linked_beliefs[0].belief.text.as_deref(),
        Some("plain is plain")
    );
    assert!(!detail.linked_beliefs_truncated);

    let bob = db.with_actor(ActorName::try_from("bob".to_string()).unwrap());
    let as_bob = bob
        .concept("notes/plain")
        .await
        .expect("notes/plain as bob");
    assert_eq!(as_bob.actor, "bob");
    assert!(as_bob.linked_beliefs.is_empty(), "{as_bob:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_concept_no_belief_names_has_an_empty_list() {
    let (name, _cleanup) = raw_rig("gecko_kn_no_beliefs").await;
    let detail = runtime()
        .database(&name)
        .concept("notes/x")
        .await
        .expect("a concept no belief names");
    assert!(detail.linked_beliefs.is_empty(), "{detail:?}");
    assert!(!detail.linked_beliefs_truncated);
}

/// Runs `ops` against `db` in one write transaction and commits it.
async fn raw_writes(db: &str, ops: Vec<GraphWrite>) {
    let mut router = shared().router(db);
    let tx = router.begin_write().await.expect("write tx");
    run_graph_writes(&tx, &ops)
        .await
        .unwrap_or_else(|e| panic!("raw writes failed: {e}"));
    tx.commit().await.expect("commit");
}

/// One write op of `tql` over `vars`, a row per entry of `rows`.
fn op(tql: &str, vars: &[&str], rows: Vec<Vec<GraphValue>>) -> GraphWrite {
    GraphWrite {
        query: tql.to_string(),
        vars: vars.iter().map(|v| v.to_string()).collect(),
        rows,
        expect_rows: None,
    }
}

/// Matches the concepts `$s` (id `$sid`) and `$h` (id `$hid`).
const ENDS: &str = "match $s isa concept, has concept-id $si; $si == $sid; \
                    $h isa concept, has concept-id $hi; $hi == $hid; ";

/// Adds a `concept-link` from `source` to `hub` with `text`.
async fn link_to(db: &str, source: &str, hub: &str, text: &str) {
    raw_write(
        db,
        &format!(
            "given $sid: string, $hid: string, $t: string; {ENDS}\
             insert $l isa concept-link, links (source: $s, target: $h), has link-text == $t;"
        ),
        &["sid", "hid", "t"],
        vec![source.into(), hub.into(), text.into()],
    )
    .await;
}

/// A raw database holding the concept `hub` and `n` source concepts, each linking
/// to it (link text `"t"`), citing it, nested under it and superseded into it.
/// Returns the source ids sorted. The ids mix case and nesting, so their order is
/// the bytes', not the numbers'.
async fn hub_rig(prefix: &str, n: usize) -> (String, Cleanup, Database, Vec<String>) {
    assert!(n >= 3);
    let (name, cleanup) = raw_rig(prefix).await;
    let mut ids: Vec<String> = (0..n - 3).map(|i| format!("s/{i:03}")).collect();
    ids.extend(["S/upper", "s/a", "s/a/b"].map(String::from));
    let concepts = std::iter::once("hub".to_string())
        .chain(ids.iter().cloned())
        .map(|id| vec![GraphValue::String(id)])
        .collect();
    let pairs = || {
        ids.iter()
            .map(|id| vec![GraphValue::String(id.clone()), "hub".into()])
            .collect::<Vec<_>>()
    };
    let edge = |insert: &str| format!("given $sid: string, $hid: string; {ENDS}insert {insert}");
    raw_writes(
        &name,
        vec![
            op(
                "given $id: string; insert $c isa concept, has concept-id == $id;",
                &["id"],
                concepts,
            ),
            op(
                &edge("$l isa concept-link, links (source: $s, target: $h), has link-text \"t\";"),
                &["sid", "hid"],
                pairs(),
            ),
            op(
                &edge("$x isa citation, links (citing-concept: $s, cited-resource: $h);"),
                &["sid", "hid"],
                pairs(),
            ),
            op(
                &edge("$x isa hierarchy, links (parent: $h, child: $s);"),
                &["sid", "hid"],
                pairs(),
            ),
            op(
                &edge(
                    "$x isa concept-supersession, \
                     links (superseded-concept: $s, replacing-concept: $h);",
                ),
                &["sid", "hid"],
                pairs(),
            ),
        ],
    )
    .await;
    ids.sort();
    let db = runtime().database(&name);
    (name, cleanup, db, ids)
}

fn link_ids(d: &ConceptDetail) -> Vec<String> {
    d.links_in.iter().map(|l| l.concept_id.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn inbound_lists_past_the_cap_keep_the_first_by_id() {
    let (_n, _c, db, ids) = hub_rig("gecko_kn_hub_over", MAX_CONCEPT_EDGES + 1).await;
    let d = db.concept("hub").await.expect("hub");
    let first = ids[..MAX_CONCEPT_EDGES].to_vec();
    assert_eq!(
        (d.cited_by.clone(), d.cited_by_truncated),
        (first.clone(), true)
    );
    assert_eq!(
        (d.children.clone(), d.children_truncated),
        (first.clone(), true)
    );
    assert_eq!(
        (d.supersedes.clone(), d.supersedes_truncated),
        (first.clone(), true)
    );
    assert_eq!(link_ids(&d), first);
    assert!(d.links_in_truncated, "{d:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn inbound_lists_at_the_cap_are_whole() {
    let (name, _c, db, ids) = hub_rig("gecko_kn_hub_at", MAX_CONCEPT_EDGES).await;
    retire(&name, &ids[0]).await;
    let d = db.concept("hub").await.expect("hub");
    assert_eq!(d.cited_by, ids);
    assert_eq!(d.children, ids);
    assert_eq!(d.supersedes, ids);
    assert_eq!(link_ids(&d), ids);
    whole(&d);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_concept_citing_twice_counts_once() {
    let (name, _c, db, ids) = hub_rig("gecko_kn_hub_cite2", MAX_CONCEPT_EDGES).await;
    // Two more citations from the first source: 102 citation rows from `cap`
    // concepts, so a limit over rows rather than concepts would cut the last one.
    for source_id in ["s2", "s3"] {
        raw_write(
            &name,
            &format!(
                "given $sid: string, $hid: string, $k: string; {ENDS}\
                 insert $x isa citation, links (citing-concept: $s, cited-resource: $h), \
                 has source-id == $k;"
            ),
            &["sid", "hid", "k"],
            vec![ids[0].clone().into(), "hub".into(), source_id.into()],
        )
        .await;
    }
    let d = db.concept("hub").await.expect("hub");
    assert_eq!(d.cited_by, ids);
    assert!(!d.cited_by_truncated, "{d:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_link_is_one_entry() {
    let (name, _c, db, ids) = hub_rig("gecko_kn_hub_duplink", MAX_CONCEPT_EDGES).await;
    // Two copies of the first source's link: 102 rows for `cap` entries.
    link_to(&name, &ids[0], "hub", "t").await;
    link_to(&name, &ids[0], "hub", "t").await;
    let d = db.concept("hub").await.expect("hub");
    assert_eq!(link_ids(&d), ids);
    assert!(!d.links_in_truncated, "{d:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_kept_source_is_cut_by_link_text_in_order() {
    let (name, _c, db, ids) = hub_rig("gecko_kn_hub_texts", MAX_CONCEPT_EDGES).await;
    let last = ids.last().unwrap().clone();
    for text in ["gamma", "alpha", "beta"] {
        link_to(&name, &last, "hub", text).await;
    }
    let d = db.concept("hub").await.expect("hub");
    assert!(d.links_in_truncated, "{d:?}");
    assert_eq!(d.links_in.len(), MAX_CONCEPT_EDGES);
    assert_eq!(
        d.links_in.last(),
        Some(&ConceptLink {
            concept_id: last,
            link_text: Some("alpha".into())
        })
    );
    assert_eq!(db.concept("hub").await.expect("hub again"), d);
}

/// catches: a field the search leaves out, a match on the body, a text whose alternatives
/// escape the other filters, and a cursor that skips a match.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_finds_concepts_by_id_title_or_description() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_kn_text");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema init");
    for (bundle, files) in [
        (
            "kb_a",
            vec![
                ("a/by-needle", "title: one", ""),
                ("a/by-text", "title: two\ndescription: a Needle in hay", ""),
                ("a/by-title", "title: The NEEDLE", ""),
                ("a/not", "title: four\ndescription: hay", "needle"),
            ],
        ),
        ("kb_b", vec![("b/needle", "title: five", "")]),
    ] {
        let okf = tmp.path().join(bundle);
        for (path, front, body) in files {
            let file = okf.join(format!("{path}.md"));
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            let text = format!("---\ntype: note\n{front}\n---\n\n{body}\n");
            std::fs::write(file, text).unwrap();
        }
        let manifest = serde_json::json!({ "name": bundle }).to_string();
        std::fs::write(okf.join("bundle.json"), manifest).unwrap();
        db.sync_okf(&okf).await.expect("sync");
    }
    let text = |q: &str| ConceptListOpts {
        q: Some(q.into()),
        ..ConceptListOpts::default()
    };
    let in_a = ["a/by-needle", "a/by-text", "a/by-title"];
    let all = ["a/by-needle", "a/by-text", "a/by-title", "b/needle"];
    assert_eq!(ids_of(&db, text("nEEdle")).await, just(&all));
    let of_a = ConceptListOpts {
        bundle: Some("kb_a".into()),
        ..text("needle")
    };
    assert_eq!(ids_of(&db, of_a).await, just(&in_a));
    assert_eq!(ids_of(&db, text("thimble")).await, just(&[]));

    let mut paged = Vec::new();
    let mut cursor = None;
    loop {
        let opts = ConceptListOpts {
            limit: std::num::NonZeroUsize::new(1),
            cursor,
            ..text("needle")
        };
        let out = db.concept_list(opts).await.expect("a page");
        paged.extend(listed(&out));
        assert!(paged.len() <= all.len(), "{paged:?}");
        cursor = out.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(paged, just(&all));
}
