//! The cache root gecko creates carries no group write under a `002` umask. The umask
//! is process-wide, so this test is the only one in its binary.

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
