//! `down` discards the runtime's cached TypeDB connection, against live TypeDB
//! (`localhost:1729`). Its cache root is an empty temp directory, so `down` finds
//! no managed server and stops nothing. This is the only test in its binary
//! because it clears `GECKO_CACHE_DIR`, which would otherwise outrank that root.
//! Orchestrated `down` exists only in an `orchestrate` build.
#![cfg(feature = "orchestrate")]

use gecko_runtime::config::TypedbMode;
use gecko_runtime::{ConnectionOpts, DownStatus, GeckoConfig, GeckoRuntime, TlsMode};

#[tokio::test(flavor = "multi_thread")]
async fn down_discards_the_cached_connection() {
    // SAFETY: the only test in this binary, run before any thread reads the env.
    unsafe { std::env::remove_var("GECKO_CACHE_DIR") };
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = GeckoConfig {
        cache_dir: Some(tmp.path().display().to_string()),
        ..GeckoConfig::default()
    };
    cfg.typedb.mode = TypedbMode::Orchestrated;
    let rt = GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some("127.0.0.1:1729".to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    assert!(!rt.is_connected(), "construction connects nothing");
    rt.databases().await.expect("list");
    assert!(rt.is_connected());
    let absent = format!("gecko_down_absent_{}", std::process::id());
    let err = rt.database(&absent).status().await.unwrap_err();
    assert!(
        rt.is_connected(),
        "a request the server refuses keeps the connection: {err}"
    );

    let down = rt.down().await.expect("down");
    assert_eq!(down.outcome, DownStatus::NotRunning, "nothing was stopped");
    assert!(!rt.is_connected(), "down discards the connection");

    rt.databases().await.expect("the next operation reconnects");
    assert!(rt.is_connected());
}
