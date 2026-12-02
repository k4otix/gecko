//! `Database::recall` against live TypeDB (`localhost:1729`): present-state and
//! temporal recall, a recall seeing another runtime's write, and the errors a
//! recall gives. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{
    ConnectionOpts, Database, ErrorCode, GeckoConfig, GeckoRuntime, ProvenanceSource, RecallOpts,
    RecallRanking,
};
use serde_json::{Map, json};

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// A runtime whose semantic index, when `embedder` is given, is enabled with it
/// and keeps its files in `dir`.
fn runtime(dir: &Path, embedder: Option<&str>) -> GeckoRuntime {
    let semantic_index = match embedder {
        Some(embedder) => SemanticIndexConfig {
            enabled: true,
            dir: Some(dir.display().to_string()),
            embedder: embedder.to_string(),
            ..SemanticIndexConfig::default()
        },
        None => SemanticIndexConfig::default(),
    };
    GeckoRuntime::new(
        GeckoConfig {
            semantic_index,
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// An OKF bundle under `dir` with one playbook deriving a belief from `gecko.args.text`.
fn bundle(dir: &Path) -> PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"recall-rig"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/derive.md"),
        "---\ntype: playbook\ntitle: derive\nengine: quickjs\nscopes: [mem:derive]\n---\n\n\
         # derive\n\n```javascript\nconst b = mem.derive(gecko.args.text, []); ({ id: b.id })\n```\n",
    )
    .unwrap();
    okf
}

/// Derives a belief with `text` through the playbook.
async fn derive(db: &Database, text: &str) {
    let mut args = Map::new();
    args.insert("text".into(), json!(text));
    let run = db
        .run_playbook("playbooks/derive", Some(&args))
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
}

fn present(text: &str) -> RecallOpts {
    RecallOpts {
        text: Some(text.to_string()),
        as_of: None,
        known_at: None,
        max_chunks: NonZeroUsize::new(10),
        source: ProvenanceSource::Tool {
            name: "recall".into(),
        },
    }
}

fn texts(outcome: &gecko_runtime::RecallOutcome) -> Vec<String> {
    outcome.chunks.iter().map(|c| c.text.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_present_recall_finds_a_belief() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_present");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(idx.path(), Some("stub")).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db, "the sky is blue").await;

    let outcome = db.recall(present("sky")).await.expect("recall");
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
    assert_eq!(outcome.ranking, RecallRanking::Similarity);
    assert_eq!(outcome.database, name);
}

/// Regression test: a present-state recall assembles no extension, so a bad
/// `[extensions] enabled` does not break it.
#[tokio::test(flavor = "multi_thread")]
async fn a_present_recall_ignores_a_bad_extension_selection() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_badext");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(idx.path(), Some("stub")).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db, "the sky is blue").await;

    let mut cfg = GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            dir: Some(idx.path().display().to_string()),
            embedder: "stub".to_string(),
            ..SemanticIndexConfig::default()
        },
        ..GeckoConfig::default()
    };
    cfg.extensions.enabled = vec!["no-such".into()];
    let bad = GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
    .database(&name);
    let outcome = bad.recall(present("sky")).await.expect("recall");
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
}

/// Without the semantic index a present-state recall returns recent, salient
/// beliefs whatever its text, and says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_without_the_index_says_it_ranked_by_salience() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_salience");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(idx.path(), None).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db, "the sky is blue").await;

    let outcome = db.recall(present("unrelated words")).await.expect("recall");
    assert_eq!(outcome.ranking, RecallRanking::Salience);
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
}

/// A recall with only `known_at` is temporal: what was believed then about then.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_at_recall_is_temporal() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_known");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(idx.path(), None).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let before = chrono::Utc::now();
    derive(&db, "the sky is blue").await;

    let opts = |at| RecallOpts {
        text: None,
        known_at: Some(at),
        ..present("")
    };
    let then = db.recall(opts(before)).await.expect("recall");
    assert_eq!(then.ranking, RecallRanking::Time);
    assert!(then.chunks.is_empty(), "{:?}", texts(&then));
    let now = db.recall(opts(chrono::Utc::now())).await.expect("recall");
    assert_eq!(texts(&now), vec!["the sky is blue".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_temporal_recall_opens_no_index() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_temporal");
    let _cleanup = Cleanup(name.clone());
    runtime(idx.path(), None)
        .database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");
    derive(
        &runtime(idx.path(), None).database(&name),
        "the sea is wide",
    )
    .await;

    let db = runtime(idx.path(), Some("no-such")).database(&name);
    let outcome = db
        .recall(RecallOpts {
            text: Some(String::new()),
            as_of: Some(chrono::Utc::now()),
            ..present("")
        })
        .await
        .expect("a temporal recall never builds the embedder");
    assert_eq!(outcome.ranking, RecallRanking::Time);
    assert_eq!(texts(&outcome), vec!["the sea is wide".to_string()]);
    assert!(!idx.path().join(format!("{name}.hnsw")).exists());
    assert!(!idx.path().join(format!("{name}.hnsw.lock")).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_embedder_fails_a_present_recall() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_noemb");
    let _cleanup = Cleanup(name.clone());
    runtime(idx.path(), None)
        .database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");
    let db = runtime(idx.path(), Some("no-such")).database(&name);
    let err = db.recall(present("sky")).await.unwrap_err();
    assert_eq!(err.to_envelope().code, ErrorCode::ConfigError, "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_database_fails_as_query_does() {
    let idx = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_missing");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(idx.path(), None).database(&name);
    let recalled = db.recall(present("sky")).await.unwrap_err();
    let queried = db
        .query("match $x isa entity;", gecko_runtime::QueryOpts::default())
        .await
        .unwrap_err();
    assert_eq!(
        recalled.to_envelope().code,
        queried.to_envelope().code,
        "{recalled:?} / {queried:?}"
    );
}

/// The gap the watermark closes: a runtime that holds the index sees a belief
/// another runtime committed, with no restart and no eviction.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_sees_a_write_from_another_runtime() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_recall_other");
    let _cleanup = Cleanup(name.clone());
    let holder = runtime(idx.path(), Some("stub")).database(&name);
    holder.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&holder, "the sky is blue").await;
    let first = holder.recall(present("grass")).await.expect("recall");
    assert_eq!(texts(&first), vec!["the sky is blue".to_string()]);

    let other = runtime(idx.path(), Some("stub")).database(&name);
    derive(&other, "the grass is green").await;

    let again = holder.recall(present("grass")).await.expect("recall");
    assert!(
        texts(&again).contains(&"the grass is green".to_string()),
        "{:?}",
        texts(&again)
    );
}

/// Regression test: a model that was never fetched fails a present-state recall
/// with an error that names the fix, never a fallback. Needs the candle embedder:
/// `cargo nextest run -p gecko-runtime --features real-embedder --test recall_test`.
#[cfg(feature = "real-embedder")]
#[tokio::test(flavor = "multi_thread")]
async fn an_unfetched_model_fails_a_present_recall() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let empty_models = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_nomodel");
    let _cleanup = Cleanup(name.clone());
    let setup = runtime(idx.path(), None).database(&name);
    setup.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&setup, "the sky is blue").await;

    let cfg = GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            dir: Some(idx.path().display().to_string()),
            embedder: "candle".to_string(),
            auto_fetch: false,
            model_path: Some(empty_models.path().display().to_string()),
            ..SemanticIndexConfig::default()
        },
        ..GeckoConfig::default()
    };
    let db = GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
    .database(&name);
    let err = db.recall(present("sky")).await.unwrap_err();
    let env = err.to_envelope();
    assert_eq!(env.code, ErrorCode::StorageError, "{}", env.message);
    assert!(
        env.message.contains("gecko model fetch"),
        "{:?}: {}",
        env.code,
        env.message
    );
}
