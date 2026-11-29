//! `gecko doctor` output and exit code, driven through the real binary. Only the
//! `config` check runs, so nothing touches a TypeDB server or the network.

use std::path::Path;
use std::process::{Command, Output};

fn doctor(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gecko"))
        .arg("--config")
        .arg(config)
        .args(["doctor", "--check", "config"])
        .args(args)
        .output()
        .expect("failed to run gecko binary")
}

#[test]
fn json_output_is_a_report_object_with_ok_and_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let good = tmp.path().join("gecko.toml");
    std::fs::write(&good, "[extensions]\nenabled = []\n").unwrap();

    let out = doctor(&good, &["--json"]);
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["checks"][0]["name"], "config");
    assert_eq!(report["checks"][0]["status"], "ok");

    let missing = tmp.path().join("absent.toml");
    let out = doctor(&missing, &["--json"]);
    assert!(!out.status.success(), "a failed check fails the exit code");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["checks"][0]["status"], "fail");
    assert_eq!(report["checks"][0]["fix"], "gecko init");
}

#[test]
fn quiet_wins_over_json_and_text_output_is_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("absent.toml");

    let out = doctor(&missing, &["--json", "--quiet"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "--quiet prints nothing");

    let out = doctor(&missing, &[]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("✗ config  "), "{text}");
    assert!(text.contains("→ fix: gecko init"), "{text}");
}
