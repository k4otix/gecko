//! `gecko up` (orchestrated) against a live TypeDB on `localhost:1729` that rejects
//! the credentials: the run must report the rejection, never download or spawn a
//! second server. The cache root is a throwaway temp dir, and the only request the
//! server sees is one failed authentication.

use std::process::Command;

use gecko_runtime::{ErrorCode, ErrorEnvelope};
use serde_json::Value;

/// A per-run value no server account uses.
fn throwaway_secret() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    (nanos ^ u128::from(std::process::id())).to_string()
}

#[test]
fn up_reports_rejected_credentials_instead_of_spawning_a_second_server() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let config = tmp.path().join("gecko.toml");
    std::fs::write(
        &config,
        format!(
            "cache_dir = {:?}\n[typedb]\nmode = \"orchestrated\"\nendpoint = \"localhost:1729\"\n",
            cache.to_string_lossy()
        ),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
        .env("GECKO_CACHE_DIR", &cache)
        .arg("--config")
        .arg(&config)
        .args(["--json", "--password", &throwaway_secret(), "up"])
        .output()
        .expect("failed to run gecko binary");

    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {out:?}"));
    let envelope: ErrorEnvelope =
        serde_json::from_value(doc["error"].clone()).expect("an `error` envelope");
    assert_eq!(envelope.code, ErrorCode::TypedbAuthFailed, "{envelope:?}");
    assert!(
        !cache.join("typedb").exists(),
        "nothing is downloaded or spawned for a server that is already running"
    );
}
