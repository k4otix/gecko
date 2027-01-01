//! The list of tools that the skill `draft-hunts` denies a model, from the real `gecko-mcp` over
//! stdio and live TypeDB (`localhost:1729`). Needs Python 3.11 as `python3`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::json;

#[allow(dead_code)]
mod common;
use common::{Rig, Settings, TestDb, spawn_mcp};

const READS: [&str; 6] = [
    "cyber_procedures",
    "cyber_findings",
    "cyber_coverage_gaps",
    "cyber_blinded",
    "playbooks",
    "playbook",
];

/// catches: a handshake that reads the list wrongly, which leaves a tool that writes undenied under
/// a config that allows writes.
#[tokio::test(flavor = "multi_thread")]
async fn a_model_is_denied_all_that_the_server_lists_but_six_reads() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_draft_hunts");
    let handle = rig.runtime().database(db.name.clone());
    handle.schema_init(None).await.expect("schema with cyber");

    let given = json!({ "settings": {
        "source": "", "bundle": "", "database": db.name, "sensors": "", "gecko": "",
        "server": env!("CARGO_BIN_EXE_gecko-mcp"), "config": rig.config, "model": "",
    }});
    let script = "../extensions/cyber-gecko/skills/draft-hunts/tests/against_gecko.py";
    let mut child = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(script))
        .arg("tools")
        .env("GECKO_CACHE_DIR", rig.config.with_file_name("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(given.to_string().as_bytes())
        .expect("write");
    drop(stdin);
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success(), "{out:?}");
    let arguments: Vec<String> = serde_json::from_slice(&out.stdout).expect("JSON");

    let after = |flag: &str| -> Vec<&str> {
        let at = arguments.iter().position(|a| a == flag).expect(flag);
        let names = arguments[at + 1].split(',');
        names
            .map(|n| n.strip_prefix("mcp__gecko__").expect(n))
            .collect()
    };
    assert_eq!(after("--allowedTools"), READS);
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let listed = client.list_all_tools().await.expect("tools/list");
    let mut others: Vec<&str> = listed.iter().map(|tool| tool.name.as_ref()).collect();
    others.retain(|name| !READS.contains(name));
    others.sort_unstable();
    assert!(
        others.contains(&"assert"),
        "the config allows writes: {others:?}"
    );
    let mut denied = after("--disallowedTools");
    denied.sort_unstable();
    assert_eq!(denied, others);
}
