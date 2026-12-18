//! `gecko doctor`'s `index` check against live TypeDB (`localhost:1729`): a database
//! whose beliefs need `gecko index rebuild`, or whose schema predates native recall,
//! is named, and one without the belief schema is left out. The server may hold
//! other databases, so each test asserts only on its own throwaway database.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_extension_api::{
    ActorId, BeliefDraft, DerivationMethod, EpistemicWriter, ProvenanceSource, RunContext,
};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::doctor::{self, CheckResult, DoctorCheck, DoctorOpts, Status};
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, RebuildOpts};

const LIVE: &str = "127.0.0.1:1729";

fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

fn conn() -> ConnectionOpts {
    ConnectionOpts {
        address: Some(LIVE.to_string()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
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

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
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

fn config() -> GeckoConfig {
    GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            embedder: "stub".to_string(),
            ..SemanticIndexConfig::default()
        },
        ..GeckoConfig::default()
    }
}

async fn index_check() -> CheckResult {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gecko.toml");
    std::fs::write(
        &path,
        "[semantic_index]\nenabled = true\nembedder = \"stub\"\n",
    )
    .unwrap();
    let report = doctor::run(&DoctorOpts {
        config_path: path,
        conn: conn(),
        only: Some(DoctorCheck::Index),
    })
    .await;
    report.checks.into_iter().next().expect("the index check")
}

/// The index check's entry for `database`, or `None` when it names none.
fn entry(check: &CheckResult, database: &str) -> Option<String> {
    let prefix = format!("{database}: ");
    check
        .detail
        .split("; ")
        .find(|part| part.starts_with(&prefix))
        .map(str::to_string)
}

/// The mem schema without the two native-recall attributes: what a database
/// holds when it was set up before them.
fn old_schema() -> String {
    let schema = mem_gecko::extension().schema().to_string();
    let kept: Vec<&str> = schema
        .lines()
        .filter(|l| {
            !(l.contains("attribute belief-embedding")
                || l.contains("attribute embedding-model")
                || l.contains("owns belief-embedding")
                || l.contains("owns embedding-model"))
        })
        .collect();
    assert_eq!(kept.len() + 4, schema.lines().count(), "four lines removed");
    kept.join("\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_guides_an_upgraded_database_to_a_rebuild() {
    let name = unique("gecko_doctor_idx");
    let _cleanup = Cleanup(name.clone());
    let conn_shared = shared();
    let mut router = conn_shared.router(&name);
    router.ensure_database().await.expect("database");
    router
        .apply_schema(gecko_engine::db::CORE_SCHEMA)
        .await
        .expect("the core schema applies");
    router
        .apply_schema(&old_schema())
        .await
        .expect("the old schema applies");

    let writer = mem_gecko::MemWriter::without_embedder(Arc::new(RouterGraphStore::from_handle(
        router.graph_handle().await.expect("handle"),
    )));
    let ctx = RunContext::new(
        ActorId::new("agent:doctor"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    for text in ["port 22 is open", "the web tier is healthy"] {
        writer
            .assert_belief(
                &ctx,
                BeliefDraft {
                    text: text.into(),
                    visibility: None,
                    confidence: Some(0.8),
                    entrenchment: None,
                    valid_from: None,
                    valid_to: None,
                },
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .expect("belief on the old schema");
    }

    let check = index_check().await;
    assert_eq!(check.status, Status::Warn, "{}", check.detail);
    let line = entry(&check, &name).expect("the old database is named");
    assert!(
        line.contains("schema predates native recall") && line.contains("gecko schema-init"),
        "{line}"
    );

    let rt = GeckoRuntime::new(config(), conn());
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema re-apply");
    let check = index_check().await;
    assert_eq!(check.status, Status::Warn, "{}", check.detail);
    let line = entry(&check, &name).expect("still named");
    assert!(line.contains("missing 2"), "{line}");
    assert!(
        line.contains(&format!("gecko index rebuild --database {name}")),
        "{line}"
    );

    db.rebuild_embeddings(RebuildOpts::default())
        .await
        .expect("rebuild");
    let check = index_check().await;
    assert_eq!(entry(&check, &name), None, "{}", check.detail);
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_index_skips_a_database_without_the_belief_schema() {
    let name = unique("gecko_doctor_nobelief");
    let _cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .ensure_database()
        .await
        .expect("database");
    let check = index_check().await;
    assert_eq!(entry(&check, &name), None, "{}", check.detail);
    assert!(!check.detail.contains(&name), "{}", check.detail);
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_index_only_notes_embeddings_a_rebuild_would_prune() {
    let name = unique("gecko_doctor_stale");
    let _cleanup = Cleanup(name.clone());
    let rt = GeckoRuntime::new(config(), conn());
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema");

    let embedder: Arc<dyn gecko_extension_api::Embedder> =
        Arc::new(gecko_semantic_index::StubEmbedder::new(1024));
    let writer = mem_gecko::MemWriter::new(
        Arc::new(RouterGraphStore::from_handle(
            shared().router(&name).graph_handle().await.expect("handle"),
        )),
        Some(embedder),
    )
    .with_clock(Arc::new(gecko_extension_api::FixedClock(
        "2020-06-01T00:00:00Z".parse().expect("timestamp"),
    )));
    let ctx = RunContext::new(
        ActorId::new("agent:doctor"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    let at = |s: &str| Some(s.parse().expect("timestamp"));
    writer
        .assert_belief(
            &ctx,
            BeliefDraft {
                text: "a window that closed after the write".into(),
                visibility: None,
                confidence: Some(0.8),
                entrenchment: None,
                valid_from: at("2020-01-01T00:00:00Z"),
                valid_to: at("2021-01-01T00:00:00Z"),
            },
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("belief live when written");

    let check = index_check().await;
    let line = entry(&check, &name).unwrap_or_else(|| {
        panic!(
            "the prunable count is noted: {} {:?}",
            check.detail, check.status
        )
    });
    assert!(line.contains("1 prunable embeddings"), "{line}");
    assert!(!line.contains("missing"), "{line}");
    assert!(
        line.contains(&format!("gecko index rebuild --database {name}")),
        "{line}"
    );
    db.rebuild_embeddings(RebuildOpts::default())
        .await
        .expect("rebuild");
    let check = index_check().await;
    assert_eq!(entry(&check, &name), None, "{}", check.detail);
}
