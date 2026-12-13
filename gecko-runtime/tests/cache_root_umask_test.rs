//! The cache root gecko creates carries no group write under a `002` umask. The umask
//! is process-wide, so every test in this binary sets the same one and no other test
//! shares the process.

#[cfg(unix)]
#[test]
fn the_cache_root_is_created_without_group_write_under_umask_002() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: `umask` takes a mode, cannot fail, and touches no memory; no other test
    // shares this process.
    unsafe { libc::umask(0o002) };
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("a").join("gecko");
    gecko_runtime::config::ensure_cache_root(&root).unwrap();
    for d in [t.path().join("a"), root] {
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "{}", d.display());
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_model_fetch_creates_the_cache_root_without_group_write_under_umask_002() {
    use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: as above; this process runs only this binary's umask-002 tests.
    unsafe { libc::umask(0o002) };
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("gecko");
    let mut cfg = GeckoConfig {
        cache_dir: Some(root.display().to_string()),
        ..GeckoConfig::default()
    };
    cfg.semantic_index.model_id = "tiny-model@rev1".to_string();
    // Nothing listens there: the download fails after the destination is created.
    cfg.semantic_index.model_source = Some("http://127.0.0.1:1".to_string());
    let rt = GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some("127.0.0.1:1".to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    assert!(rt.model_fetch(None, None).await.is_err());
    let mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "{}", root.display());
}

#[cfg(unix)]
#[test]
fn a_fetched_model_directory_is_created_without_group_write_under_umask_002() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: as above; this process runs only this binary's umask-002 tests.
    unsafe { libc::umask(0o002) };
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("gecko");
    let dest = root.join("models").join("tiny-model@rev1");
    // Nothing listens there: the download fails after the destination is created.
    let fetched = gecko_semantic_index::fetch::fetch_model(
        "tiny-model@rev1",
        &dest,
        Some("http://127.0.0.1:1"),
        false,
        &[],
        &mut |_| {},
    );
    assert!(fetched.is_err());
    for d in [root.clone(), root.join("models"), dest] {
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "{}", d.display());
    }
}
