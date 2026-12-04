//! Knowledge and schema reads over a live TypeDB (`localhost:1729`): bundles,
//! concepts and the schema text, on current and older schemas. Each test uses a
//! throwaway database; the real `gecko` database is never reached.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::{CORE_SCHEMA, run_graph_writes};
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{
    BundleInfo, ConceptListOpts, ConceptListOutcome, ConnectionOpts, Database, GeckoConfig,
    GeckoRuntime, MAX_CONCEPT_PAGE, RuntimeError, TrustTierFilter,
};

const LIVE: &str = "127.0.0.1:1729";

/// The core schema as it stood before the O2, O7, O7b and O3 labels and the
/// `concept plays citation:cited-resource` role-play.
const PRE_O2_SCHEMA: &str = include_str!("fixtures/core_schema_pre_o2.tql");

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

/// A bundle and one contained concept, raw-inserted into a database on `schema`.
async fn raw_rig(prefix: &str, schema: &str) -> (String, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .apply_schema(schema)
        .await
        .expect("schema");
    insert_concept(&name, "notes/x").await;
    contain(&name, "raw", "notes/x").await;
    (name, cleanup)
}

#[tokio::test(flavor = "multi_thread")]
async fn bundles_on_a_pre_o2_schema() {
    let (name, _cleanup) = raw_rig("gecko_kn_pre_o2", PRE_O2_SCHEMA).await;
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
async fn bundles_without_retired_at() {
    let (name, _cleanup) = raw_rig("gecko_kn_legacy", &legacy_schema()).await;
    let out = runtime().database(&name).bundles().await.expect("bundles");
    assert_eq!(out.bundles.len(), 1, "{out:?}");
    assert_eq!(
        (
            out.bundles[0].live_concepts,
            out.bundles[0].retired_concepts
        ),
        (1, 0)
    );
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
async fn concept_list_on_a_pre_o2_schema() {
    let (name, _cleanup) = raw_rig("gecko_kn_list_pre_o2", PRE_O2_SCHEMA).await;
    let db = runtime().database(&name);
    let x = just(&["notes/x"]);
    assert_eq!(ids_of(&db, ConceptListOpts::default()).await, x);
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

#[tokio::test(flavor = "multi_thread")]
async fn concept_list_without_retired_at() {
    let (name, _cleanup) = raw_rig("gecko_kn_list_legacy", &legacy_schema()).await;
    let db = runtime().database(&name);
    let x = just(&["notes/x"]);
    assert_eq!(ids_of(&db, retired(true)).await, just(&[]));
    assert_eq!(ids_of(&db, retired(false)).await, x);
    assert_eq!(ids_of(&db, ConceptListOpts::default()).await, x);
    assert_eq!(ids_of(&db, status("stable")).await, x);
    let out = db.concept_list(ConceptListOpts::default()).await.unwrap();
    assert_eq!(out.concepts[0].retired_at, None);
}
