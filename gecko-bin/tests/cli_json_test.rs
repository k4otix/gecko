//! `gecko --json` through the real binary: the single JSON document on stdout, for
//! the outcomes and failures that need no TypeDB server. Every test that names a
//! server points it at the unreachable `127.0.0.1:1`, so none can reach a real one.

use std::path::Path;
use std::process::{Command, Output};

use gecko_runtime::{ErrorCode, ErrorEnvelope, InitOutcome};
use serde_json::Value;

/// The address nothing listens on.
const UNREACHABLE: &str = "127.0.0.1:1";

const ORCHESTRATED: &str = "[typedb]\nmode = \"orchestrated\"\n";
const EXTERNAL: &str = "[typedb]\nmode = \"external\"\n";

fn gecko(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gecko"))
        .args(args)
        .output()
        .expect("failed to run gecko binary")
}

fn write_config(dir: &Path, body: &str) -> String {
    let path = dir.join("gecko.toml");
    std::fs::write(&path, body).unwrap();
    path.to_str().unwrap().to_string()
}

/// The envelope of a `{"error": ...}` document on stdout; asserts exit code 1.
fn error_envelope(out: &Output) -> ErrorEnvelope {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {out:?}"));
    serde_json::from_value(doc["error"].clone()).expect("an `error` envelope")
}

#[test]
fn cli_json_drop_reserved_database_is_refused_without_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), ORCHESTRATED);
    let out = gecko(&[
        "--json",
        "--address",
        UNREACHABLE,
        "--config",
        &config,
        "drop",
        "gecko",
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::ReservedDatabase);
    assert_eq!(envelope.field.as_deref(), Some("database"));
    assert!(!envelope.message.contains("gecko up"), "{envelope:?}");
}

#[test]
fn cli_json_unreachable_server_carries_the_up_hint_only_when_orchestrated() {
    let dir = tempfile::tempdir().unwrap();
    for (body, hint) in [(ORCHESTRATED, true), (EXTERNAL, false)] {
        let config = write_config(dir.path(), body);
        let out = gecko(&[
            "--json",
            "--address",
            UNREACHABLE,
            "--config",
            &config,
            "databases",
        ]);
        let envelope = error_envelope(&out);
        assert_eq!(envelope.code, ErrorCode::TypedbUnreachable, "{body}");
        assert_eq!(envelope.message.contains("gecko up"), hint, "{envelope:?}");
    }
}

#[test]
fn cli_json_init_creates_then_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gecko.toml");
    let config_arg = config.to_str().unwrap();

    let first = gecko(&["init", "--json", "--config", config_arg]);
    assert!(first.status.success(), "{first:?}");
    let outcome: InitOutcome = serde_json::from_slice(&first.stdout).unwrap();
    assert!(outcome.created);
    assert_eq!(outcome.path, config);

    let second = gecko(&["--json", "--config", config_arg, "init"]);
    assert!(second.status.success(), "{second:?}");
    let outcome: InitOutcome = serde_json::from_slice(&second.stdout).unwrap();
    assert!(!outcome.created);
}

#[test]
fn cli_json_doctor_both_flag_positions_and_quiet_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), EXTERNAL);

    let positions: [&[&str]; 2] = [
        &["doctor", "--check", "config", "--json"],
        &["--json", "doctor", "--check", "config"],
    ];
    for tail in positions {
        let mut args = vec!["--config", config.as_str()];
        args.extend_from_slice(tail);
        let out = gecko(&args);
        assert!(out.status.success(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], true, "{tail:?}");
        assert!(report["checks"].is_array(), "{tail:?}");
    }

    let out = gecko(&[
        "--config", &config, "doctor", "--check", "config", "--quiet", "--json",
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "--quiet wins over --json");
}

#[test]
fn cli_json_invalid_run_args_emits_error_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), EXTERNAL);
    let out = gecko(&[
        "--json",
        "--config",
        &config,
        "run",
        "playbooks/x",
        "--args",
        "[]",
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::InvalidInput);
    assert_eq!(envelope.field.as_deref(), Some("args"));
}

#[test]
fn cli_json_blank_actor_in_config_emits_config_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "[identity]\nactor = \"   \"\n");
    let out = gecko(&["--json", "--config", &config, "status"]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::ConfigError);
    assert_eq!(envelope.field.as_deref(), Some("identity.actor"));
}
