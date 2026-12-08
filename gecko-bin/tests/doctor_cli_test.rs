//! `gecko doctor` output and exit code, driven through the real binary. The
//! `config` tests touch no TypeDB server or network; the `typedb` test makes one
//! read-only, failing authentication against the live server on `localhost:1729`.

use std::path::Path;
use std::process::{Command, Output};

fn doctor(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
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

/// A per-run value no server account uses.
fn throwaway_secret() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    (nanos ^ u128::from(std::process::id())).to_string()
}

#[test]
fn rejected_credentials_fail_the_typedb_check_even_in_external_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("gecko.toml");
    std::fs::write(
        &config,
        "[typedb]\nmode = \"external\"\nendpoint = \"localhost:1729\"\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
        .arg("--config")
        .arg(&config)
        .args(["--password", &throwaway_secret()])
        .args(["doctor", "--check", "typedb", "--json"])
        .output()
        .expect("failed to run gecko binary");

    assert!(!out.status.success(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let check = &report["checks"][0];
    assert_eq!(check["name"], "typedb");
    assert_eq!(check["status"], "fail", "{check}");
    let fix = check["fix"].as_str().unwrap_or_default();
    assert!(fix.contains("--password"), "{check}");
    assert!(!fix.contains("gecko up"), "{check}");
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
