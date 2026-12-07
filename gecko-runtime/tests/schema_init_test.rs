//! `schema-init` over a live TypeDB (`localhost:1729`): a database holding an earlier
//! alpha schema that the shipped one cannot be applied over fails with the drop and
//! re-init hint. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, RuntimeError};

const LIVE: &str = "127.0.0.1:1729";
const HINT: &str = "and run `gecko schema-init`";

/// The shipped `bundle` `@doc`, and an earlier text in its place.
const BUNDLE_DOC: &str = "An OKF documentation bundle synced into this database";
const EARLIER_BUNDLE_DOC: &str = "An earlier alpha's OKF bundle";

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

/// A database holding the core schema with an earlier `bundle` `@doc`, which `define`
/// refuses to change.
async fn earlier_alpha_db(prefix: &str) -> (String, Cleanup) {
    assert!(CORE_SCHEMA.contains(BUNDLE_DOC), "the shipped bundle @doc");
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .apply_schema(&CORE_SCHEMA.replace(BUNDLE_DOC, EARLIER_BUNDLE_DOC))
        .await
        .expect("the earlier core schema applies");
    (name, cleanup)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_alpha_schema_fails_with_the_rebuild_hint() {
    let (name, _cleanup) = earlier_alpha_db("gecko_si_stale").await;
    let err = runtime()
        .database(&name)
        .schema_init(None)
        .await
        .expect_err("the shipped core cannot change the bundle @doc");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(err.to_string().contains(HINT), "{err}");
    assert!(
        err.to_string().contains(&format!("`gecko drop {name}`")),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_schema_failure_has_no_rebuild_hint() {
    let (name, _cleanup) = earlier_alpha_db("gecko_si_custom").await;
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("core.tql");
    std::fs::write(&custom, CORE_SCHEMA).unwrap();
    let err = runtime()
        .database(&name)
        .schema_init(Some(&custom))
        .await
        .expect_err("the custom core cannot change the bundle @doc");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(!err.to_string().contains(HINT), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_database_initializes_twice() {
    let name = unique("gecko_si_fresh");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("first schema-init");
    db.schema_init(None).await.expect("a re-run is idempotent");
}
