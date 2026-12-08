//! `gecko sync` through the real binary on a bundle that cannot be read. No TypeDB
//! is needed: the parse fails before any connection is opened.

use std::process::Command;

/// Regression test: with no `--database`, a missing bundle still announces the
/// parse on stdout and fails with the parse error, as with `--database`.
#[test]
fn a_missing_bundle_announces_the_parse_and_fails_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gecko.toml");
    std::fs::write(
        &config,
        "[typedb]\nendpoint = \"127.0.0.1:1\"\nmode = \"external\"\n",
    )
    .unwrap();
    let missing = dir.path().join("absent");

    for database in [None, Some("gecko_test_sync_missing_bundle")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gecko"));
        cmd.env_remove("GECKO_TYPEDB_PASSWORD");
        cmd.arg("--config").arg(&config).arg("sync").arg(&missing);
        if let Some(name) = database {
            cmd.arg("--database").arg(name);
        }
        let out = cmd.output().expect("spawn gecko");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{database:?}: the sync fails");
        assert_eq!(
            stdout,
            format!("Parsing bundle at {}...\n", missing.display()),
            "{database:?}"
        );
        assert!(
            stderr.contains(&format!(
                "Failed to parse OKF bundle: I/O error reading '{}': ",
                missing.display()
            )),
            "{database:?}: {stderr}"
        );
    }
}
