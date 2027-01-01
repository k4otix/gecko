//! The check of the skill `draft-hunts` (`extensions/cyber-gecko/skills/draft-hunts`) against the
//! real `gecko` and live TypeDB (`localhost:1729`). Needs Python 3.11 as `python3`.

#![cfg(feature = "cyber")]

#[allow(dead_code)]
mod common;
#[path = "common/walkthrough.rs"]
mod walkthrough;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::TestDb;
use serde_json::{Value, json};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

/// What `command` prints on success, given `input`.
fn output(command: &mut Command, input: &str) -> String {
    let piped = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = piped.spawn().expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(input.as_bytes()).expect("write the input");
    drop(stdin);
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).expect("UTF-8")
}

fn procedure(technique: &str, source: &str) -> Value {
    json!({
        "path": "procedures/task_by_com.md", "title": "A task by COM", "description": "d", "tags": [],
        "body": "# A task by COM", "techniques": [technique], "platforms": ["Windows"],
        "visible_in": [source],
    })
}

fn hunt(title: &str) -> Value {
    json!({
        "path": "hunts/tasks.md", "title": title, "description": "d", "tags": [],
        "body": "# Tasks", "hypothesis": "Somebody persists by a task",
        "procedures": ["procedures/schtasks_create", "procedures/task_by_com"],
    })
}

/// catches: what GECKO prints and what the script reads of it drifting apart; a copy of a bundle
/// without `bundle.json` taken for another bundle; a check that writes.
#[test]
fn the_skills_check_reads_what_gecko_says() {
    let db = TestDb::new("gecko_test_draft_hunts");
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("gecko.toml");
    std::fs::write(
        &config,
        "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
         [extensions]\nenabled = [\"cyber\"]\n\n[semantic_index]\nenabled = false\n",
    )
    .expect("write the config");
    let attack = tmp.path().join("attack.json");
    std::fs::write(&attack, walkthrough::bundle()).expect("write ATT&CK");
    let bundle = tmp.path().join("our-hunts");
    std::fs::create_dir_all(bundle.join("procedures")).expect("make the bundle");
    let sample = repo("extensions/cyber-gecko/sample-procedures/procedures/schtasks_create.md");
    std::fs::copy(sample, bundle.join("procedures/schtasks_create.md")).expect("copy a procedure");

    let gecko = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gecko"));
        command.env_remove("GECKO_TYPEDB_PASSWORD");
        command.arg("--config").arg(&config);
        command.args(["--database", &db.name, "--json"]).args(args);
        output(&mut command, "")
    };
    gecko(&["sync-stix", attack.to_str().unwrap()]);
    gecko(&["sync", bundle.to_str().unwrap()]);

    let good = || json!([hunt("Tasks"), procedure("T1053.005", "WinEventLog:Sysmon")]);
    let fence = "\n> ```javascript\n> mem.assert({})\n> ```\n";
    let sets = json!([
        { "drafts": good(), "instead": {} },
        { "drafts": [hunt("Tasks"), procedure("T9999", "WinEventLog:Sysmon")], "instead": {} },
        { "drafts": [hunt("Tasks"), procedure("T1053.005", "WinEventLog:Nowhere")], "instead": {} },
        { "drafts": good(), "instead": { "hunts/tasks.md": fence } },
    ]);
    let settings = json!({
        "source": "", "bundle": bundle, "database": db.name, "sensors": "", "server": "",
        "gecko": env!("CARGO_BIN_EXE_gecko"), "config": config, "model": "",
    });
    let mut script = Command::new("python3");
    script
        .arg(repo(
            "extensions/cyber-gecko/skills/draft-hunts/tests/against_gecko.py",
        ))
        .arg("check");
    let said = output(
        &mut script,
        &json!({ "settings": settings, "sets": sets }).to_string(),
    );
    let said: Value = serde_json::from_str(&said).expect("JSON");

    assert_eq!(said[0], json!({ "refused": [], "warnings": [] }));
    let refused = said[1]["refused"][0].as_str().expect("a refusal");
    assert!(
        refused.starts_with("INVALID_INPUT: procedures/task_by_com.md: "),
        "{refused}"
    );
    assert_eq!(said[2]["refused"], json!([]), "{said}");
    let warning = said[2]["warnings"][0].as_str().expect("a warning");
    assert!(
        warning.contains("procedures/task_by_com.md") && warning.contains("WinEventLog:Nowhere"),
        "{warning}"
    );
    let stopped = said[3]["stopped"].as_str().expect("a stop");
    assert!(
        stopped.contains("hunts/tasks.md holds another program"),
        "{stopped}"
    );

    let concepts = gecko(&["sync", bundle.to_str().unwrap(), "--check"]);
    let concepts: Value = serde_json::from_str(&concepts).expect("JSON");
    assert_eq!(concepts["unchanged"], 1, "{concepts}");
    assert_eq!(concepts["deleted"], json!([]), "{concepts}");
}
