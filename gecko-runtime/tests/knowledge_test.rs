//! Knowledge and schema reads over a live TypeDB (`localhost:1729`): bundles,
//! concepts and the schema text, on current and older schemas. Each test uses a
//! throwaway database; the real `gecko` database is never reached.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_engine::db::{CORE_SCHEMA, run_graph_writes};
use gecko_extension_api::{GraphValue, GraphWrite};
use gecko_runtime::{BundleInfo, ConnectionOpts, GeckoConfig, GeckoRuntime};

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
