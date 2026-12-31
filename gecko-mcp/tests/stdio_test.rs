//! The `gecko-mcp` binary driven by an MCP client over stdio, against live TypeDB
//! (`localhost:1729`): tools over each policy, runs that succeed and fail, startup
//! refusals, the password from the environment, a server that comes back, and a
//! clean exit once stdin closes. Each test uses throwaway databases; the
//! real `gecko` database is never reached.

use std::collections::BTreeSet;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::ServiceExt;
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

mod common;
use common::{
    Rig, Settings, TestDb, call, command, error_body, error_code, setup, spawn_mcp, spawn_mcp_with,
    success, sync_bundle, toml_str,
};

#[tokio::test(flavor = "multi_thread")]
async fn status_and_run_work_over_stdio() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_stdio");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let status = success(&call(&client, "status", json!({})).await);
    assert_eq!(status["database"], db.name.as_str(), "{status}");
    let bundles = status["bundles"].as_array().expect("bundles");
    assert!(!bundles.is_empty(), "{status}");
    for bundle in bundles {
        assert!(bundle["name"].is_string(), "{status}");
        assert!(bundle.get("path").is_none(), "no host path: {status}");
    }

    let run = success(&call(&client, "run", json!({"concept_id": "playbooks/first"})).await);
    assert_eq!(run["execution"]["success"], true, "{run}");
    assert_eq!(run["actor"], "system", "{run}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn playbooks_then_playbook_then_run_over_stdio() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_stdio_playbooks");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let list = success(&call(&client, "playbooks", json!({})).await);
    assert_eq!(list["database"], db.name.as_str(), "{list}");
    assert!(list.get("actor").is_none(), "{list}");
    let rows = list["playbooks"].as_array().expect("playbooks");
    let ids: Vec<&str> = rows
        .iter()
        .map(|p| p["concept_id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        ids,
        [
            "playbooks/fails",
            "playbooks/first",
            "playbooks/human",
            "playbooks/second"
        ],
        "{list}"
    );
    for row in rows {
        assert_eq!(row["bundles"], json!(["mcp-rig"]), "{list}");
    }
    assert_eq!(list["has_more"], false, "{list}");

    let one = success(
        &call(
            &client,
            "playbook",
            json!({"concept_id": "playbooks/first"}),
        )
        .await,
    );
    assert_eq!(one["concept_id"], "playbooks/first", "{one}");
    assert!(
        one["body"].as_str().is_some_and(|b| b.contains("```")),
        "{one}"
    );

    let missing = call(&client, "playbook", json!({"concept_id": "nope"})).await;
    assert_eq!(error_code(&missing), "NOT_FOUND");
    let too_many = call(&client, "playbooks", json!({"limit": 201})).await;
    assert_eq!(error_code(&too_many), "INVALID_INPUT");

    let run = success(&call(&client, "run", json!({"concept_id": ids[1]})).await);
    assert_eq!(run["execution"]["success"], true, "{run}");
    client.cancel().await.expect("client closes");
}

/// `playbooks` forwards each filter and refuses a bad one; `run` of a deprecated,
/// superseded playbook reports its `lifecycle`.
#[tokio::test(flavor = "multi_thread")]
async fn playbooks_filters_and_run_lifecycle_over_stdio() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_stdio_playbook_filters");
    setup(&rig, &db).await;
    let extra = tempfile::TempDir::new().expect("temp dir");
    let life = extra.path().join("life");
    std::fs::create_dir_all(life.join("playbooks")).expect("life dir");
    std::fs::write(life.join("bundle.json"), r#"{"name": "life"}"#).expect("bundle.json");
    let playbook = |extra: &str| {
        format!(
            "---\ntype: playbook\ntitle: t\nengine: quickjs\n{extra}---\n\n# t\n\n\
             ```javascript\n1\n```\n"
        )
    };
    std::fs::write(
        life.join("playbooks/old.md"),
        playbook("status: deprecated\nsuperseded_by: new.md\n"),
    )
    .expect("old.md");
    std::fs::write(life.join("playbooks/new.md"), playbook("")).expect("new.md");
    sync_bundle(&db, &life).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let ids = |list: &serde_json::Value| -> Vec<String> {
        list["playbooks"]
            .as_array()
            .expect("playbooks")
            .iter()
            .map(|p| p["concept_id"].as_str().expect("id").to_string())
            .collect()
    };
    let prefix = success(&call(&client, "playbooks", json!({"prefix": "playbooks/o"})).await);
    assert_eq!(ids(&prefix), ["playbooks/old"], "{prefix}");
    let q = success(&call(&client, "playbooks", json!({"q": "FIRST"})).await);
    assert!(ids(&q).contains(&"playbooks/first".to_string()), "{q}");
    assert!(!ids(&q).contains(&"playbooks/second".to_string()), "{q}");
    let deprecated =
        success(&call(&client, "playbooks", json!({"okf_status": "deprecated"})).await);
    assert_eq!(ids(&deprecated), ["playbooks/old"], "{deprecated}");
    assert_eq!(
        deprecated["playbooks"][0]["superseded_by"],
        json!(["playbooks/new"])
    );
    let stale = success(&call(&client, "playbooks", json!({"stale": true})).await);
    assert!(ids(&stale).is_empty(), "{stale}");
    let over = "x".repeat(257);
    for bad in [
        json!({"prefix": ""}),
        json!({"q": ""}),
        json!({"okf_status": ""}),
        json!({"stale": "maybe"}),
        json!({"prefix": over}),
        json!({"q": over}),
    ] {
        let refused = call(&client, "playbooks", bad.clone()).await;
        assert_eq!(error_code(&refused), "INVALID_INPUT", "{bad}");
    }

    let run = success(&call(&client, "run", json!({"concept_id": "playbooks/old"})).await);
    assert_eq!(run["execution"]["success"], true, "{run}");
    assert_eq!(run["lifecycle"]["okf_status"], "deprecated", "{run}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_playbook_is_an_error_with_its_outcome() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_fails");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let result = call(&client, "run", json!({"concept_id": "playbooks/fails"})).await;
    let body = error_body(&result);
    assert!(body["run_id"].is_string(), "{body}");
    assert!(body["execution"]["failure"]["kind"].is_string(), "{body}");
    assert_eq!(body["execution"]["success"], false, "{body}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_cannot_name_a_method() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_human");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let result = call(&client, "run", json!({"concept_id": "playbooks/human"})).await;
    let body = error_body(&result);
    assert_eq!(body["execution"]["success"], false, "{body}");
    let message = body["execution"]["failure"]["message"]
        .as_str()
        .expect("a failure message");
    assert!(
        message.contains("`method`") || message.contains("method"),
        "{body}"
    );
    let beliefs = success(&call(&client, "beliefs", json!({})).await);
    assert_eq!(beliefs["beliefs"], json!([]), "{beliefs}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn running_an_unknown_concept_is_a_not_found_tool_error() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_unknown");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let result = call(&client, "run", json!({"concept_id": "playbooks/nope"})).await;
    assert_eq!(error_code(&result), "NOT_FOUND");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_actor_comes_from_the_config() {
    let rig = Rig::with(Settings {
        actor: Some("agent-a".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_actor");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let run = success(&call(&client, "run", json!({"concept_id": "playbooks/first"})).await);
    assert_eq!(run["actor"], "agent-a", "{run}");
    client.cancel().await.expect("client closes");
}

/// Regression test: over stdio, writes and a recall share the session's run, and an
/// assert citing a recalled belief is linked to that recall.
#[tokio::test(flavor = "multi_thread")]
async fn recall_then_assert_links_over_stdio() {
    let rig = Rig::with(Settings {
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_link");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let ep = success(&call(&client, "observe", json!({"text": "port 4444 open"})).await);
    let belief = success(
        &call(
            &client,
            "assert",
            json!({"text": "a listener runs on 4444", "evidence": [ep["id"]]}),
        )
        .await,
    );
    let recalled = success(&call(&client, "recall", json!({"text": "listener 4444"})).await);
    assert_eq!(recalled["ranking"], "similarity", "{recalled}");
    assert!(
        recalled["chunks"]
            .as_array()
            .expect("chunks")
            .iter()
            .any(|c| c["id"] == belief["id"]),
        "{recalled}"
    );
    let synth = success(
        &call(
            &client,
            "assert",
            json!({"text": "the host runs a backdoor", "evidence": [belief["id"]]}),
        )
        .await,
    );
    for result in [&belief, &recalled, &synth] {
        assert_eq!(result["run_id"], ep["run_id"], "{result}");
    }
    let prov = success(&call(&client, "provenance", json!({"id": synth["id"]})).await);
    assert_eq!(
        prov["retrievals"].as_array().map(Vec::len),
        Some(1),
        "{prov}"
    );
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_then_query_succeed_over_stdio() {
    let rig = Rig::new();
    let root = rig.okf_dir.parent().expect("the bundle has a parent");
    let mcp = format!(
        "\n[mcp]\nallow_query = true\nsync_roots = [{}]\n",
        toml_str(root.to_str().expect("utf-8 temp path"))
    );
    let mut text = std::fs::read_to_string(&rig.config).expect("read gecko.toml");
    text.push_str(&mcp);
    std::fs::write(&rig.config, text).expect("write gecko.toml");
    let db = TestDb::new("mcp_sync_query");
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let bundle = rig.okf_dir.to_str().expect("utf-8 temp path");
    let synced = success(&call(&client, "sync", json!({"bundle_path": bundle})).await);
    assert_eq!(synced["bundle_name"], "mcp-rig", "{synced}");
    assert!(
        synced["concepts_found"].as_u64().expect("a count") >= 1,
        "{synced}"
    );

    let tql = "match $c isa concept, has concept-id $id; select $id;";
    let answer = success(&call(&client, "query", json!({"tql": tql})).await);
    assert_eq!(answer["kind"], "rows", "{answer}");
    let rows = answer["rows"].as_array().expect("rows");
    assert!(
        rows.iter()
            .any(|row| row.to_string().contains("playbooks/first")),
        "{answer}"
    );
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn help_never_shows_the_password_from_the_environment() {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko-mcp"));
    cmd.arg("--help")
        .env("GECKO_TYPEDB_PASSWORD", "s3cret-from-env");
    let (ok, stdout, stderr) = exit_of(cmd).await;
    assert!(ok, "--help exits cleanly: {stderr}");
    assert!(stdout.contains("GECKO_TYPEDB_PASSWORD"), "{stdout}");
    assert!(!stdout.contains("s3cret-from-env"), "{stdout}");
}

/// Runs the binary with stdin closed and returns its exit success, stdout and stderr.
async fn exit_of(mut cmd: tokio::process::Command) -> (bool, String, String) {
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        cmd.stdin(Stdio::null()).kill_on_drop(true).output(),
    )
    .await
    .expect("the binary exits")
    .expect("spawn gecko-mcp");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_config_exits_with_an_error() {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko-mcp"));
    cmd.args(["--config", "/nonexistent/gecko.toml", "--database", "x"]);
    let (ok, stdout, stderr) = exit_of(cmd).await;
    assert!(!ok, "a missing config fails startup");
    assert!(stderr.contains("/nonexistent/gecko.toml"), "{stderr}");
    assert!(stdout.is_empty(), "stdout carries nothing: {stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_database_exits_with_an_error() {
    let rig = Rig::new();
    let (ok, stdout, stderr) = exit_of(command(&rig, "  ", &[], &[])).await;
    assert!(!ok, "a blank database fails startup: {stderr}");
    assert!(stderr.contains("database"), "{stderr}");
    assert!(stdout.is_empty(), "stdout carries nothing: {stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_obsolete_dir_key_exits_with_an_error() {
    let rig = Rig::with(Settings {
        semantic_index: Some(format!("dir = {}", toml_str("/abs/idx"))),
        ..Settings::default()
    });
    let (ok, stdout, stderr) = exit_of(command(&rig, "mcp_olddir", &[], &[])).await;
    assert!(!ok, "an obsolete index dir fails startup");
    assert!(stderr.contains("[semantic_index] dir"), "{stderr}");
    assert!(stdout.is_empty(), "stdout carries nothing: {stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ca_cert_without_tls_exits_with_an_error() {
    let rig = Rig::new();
    let (ok, stdout, stderr) = exit_of(command(
        &rig,
        "mcp_cacert",
        &["--ca-cert", "/abs/ca.pem"],
        &[],
    ))
    .await;
    assert!(!ok, "--ca-cert without --tls fails startup");
    assert!(stderr.contains("--tls"), "{stderr}");
    assert!(stdout.is_empty(), "stdout carries nothing: {stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relative_ca_cert_exits_with_an_error() {
    let rig = Rig::new();
    let args = ["--tls", "--ca-cert", "certs/ca.pem"];
    let (ok, stdout, stderr) = exit_of(command(&rig, "mcp_cacert", &args, &[])).await;
    assert!(!ok, "a relative --ca-cert fails startup");
    assert!(stderr.contains("--ca-cert"), "{stderr}");
    assert!(stderr.contains("certs/ca.pem"), "{stderr}");
    assert!(stdout.is_empty(), "stdout carries nothing: {stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_password_is_read_from_the_environment() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_password");
    setup(&rig, &db).await;

    let wrong = spawn_mcp(&rig, &db.name, &[("GECKO_TYPEDB_PASSWORD", "wrong")]).await;
    let result = call(&wrong, "status", json!({})).await;
    assert_eq!(error_code(&result), "TYPEDB_AUTH_FAILED");
    wrong.cancel().await.expect("client closes");

    let right = spawn_mcp(&rig, &db.name, &[("GECKO_TYPEDB_PASSWORD", "password")]).await;
    success(&call(&right, "status", json!({})).await);
    right.cancel().await.expect("client closes");
}

/// A TCP relay from a local port onto the live server.
struct Relay {
    accept: JoinHandle<()>,
    links: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Relay {
    async fn start(port: u16) -> Relay {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind the relay port");
        let links: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let held = Arc::clone(&links);
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let link = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(common::LIVE).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                held.lock().unwrap_or_else(|e| e.into_inner()).push(link);
            }
        });
        Relay { accept, links }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accept.abort();
        for link in self
            .links
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            link.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_server_is_a_tool_error_and_the_session_survives() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_unreachable");
    setup(&rig, &db).await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("local address")
        .port();
    let address = format!("127.0.0.1:{port}");
    let client = spawn_mcp_with(&rig, &db.name, &["--address", &address], &[]).await;

    let result = call(&client, "status", json!({})).await;
    assert_eq!(error_code(&result), "TYPEDB_UNREACHABLE");

    let _relay = Relay::start(port).await;
    let status = success(&call(&client, "status", json!({})).await);
    assert_eq!(status["database"], db.name.as_str(), "{status}");
    client.cancel().await.expect("client closes");
}

/// catches: the wrong file, start or override wired into the binary; a failing `status` that says
/// nothing of the address that was corrected since.
#[tokio::test(flavor = "multi_thread")]
async fn status_names_what_waits_for_a_restart() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_restart");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let status = success(&call(&client, "status", json!({})).await);
    assert!(status.get("config").is_none(), "{status}");
    let renamed = format!("{}\n[identity]\nactor = \"ann\"\n", rig.config_text);
    std::fs::write(&rig.config, renamed).expect("edit gecko.toml");
    let status = success(&call(&client, "status", json!({})).await);
    assert_eq!(
        status["config"],
        json!({"state": "changed", "settings": ["identity.actor"]})
    );
    client.cancel().await.expect("client closes");

    let dead = rig.config_text.replace(common::LIVE, "127.0.0.1:1");
    std::fs::write(&rig.config, dead).expect("write a dead endpoint");
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    std::fs::write(&rig.config, &rig.config_text).expect("correct the endpoint");
    let result = call(&client, "status", json!({})).await;
    assert_eq!(error_code(&result), "TYPEDB_UNREACHABLE");
    let notes = error_body(&result)["notes"].to_string();
    assert!(notes.contains("typedb.endpoint"), "{notes}");
    assert!(!notes.contains(common::LIVE), "{notes}");
    client.cancel().await.expect("client closes");

    let client = spawn_mcp_with(&rig, &db.name, &["--address", common::LIVE], &[]).await;
    let moved = rig.config_text.replace(common::LIVE, "127.0.0.1:1");
    std::fs::write(&rig.config, moved).expect("edit gecko.toml");
    let status = success(&call(&client, "status", json!({})).await);
    assert!(
        status.get("config").is_none(),
        "the flag decides the address: {status}"
    );
    client.cancel().await.expect("client closes");
}

async fn tool_names(rig: &Rig) -> BTreeSet<String> {
    let client = spawn_mcp(rig, "mcp_tools", &[]).await;
    let names = client
        .list_all_tools()
        .await
        .expect("tools/list")
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    client.cancel().await.expect("client closes");
    names
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_policy_lists_its_tools_over_stdio() {
    let roots = tempfile::tempdir().expect("temp dir");
    let root = toml_str(roots.path().to_str().expect("utf-8 temp path"));
    let open = Rig::with(Settings {
        mcp: Some(format!("allow_query = true\nsync_roots = [{root}]")),
        ..Settings::default()
    });
    assert_eq!(
        tool_names(&open).await,
        set(&[
            "recall",
            "status",
            "run",
            "playbooks",
            "playbook",
            "beliefs",
            "belief",
            "provenance",
            "blast_radius",
            "observations",
            "query",
            "sync"
        ])
    );
    assert_eq!(
        tool_names(&Rig::new()).await,
        set(&[
            "recall",
            "status",
            "run",
            "playbooks",
            "playbook",
            "beliefs",
            "belief",
            "provenance",
            "blast_radius",
            "observations"
        ])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_extension_fails_run_but_not_status() {
    let rig = Rig::with(Settings {
        extensions: "[\"nobody\"]".to_string(),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_badext");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let status = success(&call(&client, "status", json!({})).await);
    assert_eq!(status["database"], db.name.as_str(), "{status}");
    let result = call(&client, "run", json!({"concept_id": "playbooks/first"})).await;
    assert_eq!(error_code(&result), "CONFIG_ERROR");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_stdin_exits_cleanly() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_close");
    setup(&rig, &db).await;
    let mut child = command(&rig, &db.name, &[], &[])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn gecko-mcp");
    let stdout = child.stdout.take().expect("child stdout");
    let stdin = child.stdin.take().expect("child stdin");
    let client = ().serve((stdout, stdin)).await.expect("client connects");

    success(&call(&client, "run", json!({"concept_id": "playbooks/first"})).await);
    client.cancel().await.expect("client closes");

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("the server exits once stdin closes")
        .expect("wait for gecko-mcp");
    assert!(status.success(), "a clean exit: {status}");

    let outcome = rig
        .runtime()
        .database(db.name.clone())
        .run_playbook("playbooks/second", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run in process");
    assert!(outcome.execution.success(), "{outcome:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_read_tools_list_and_answer_over_stdio() {
    let rig = Rig::with(Settings {
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_reads");
    setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let ep = success(&call(&client, "observe", json!({"text": "port 4444 open"})).await);
    let belief = success(
        &call(
            &client,
            "assert",
            json!({"text": "a listener runs on 4444", "evidence": [ep["id"]]}),
        )
        .await,
    );
    let id = belief["id"].clone();

    let listed = success(&call(&client, "beliefs", json!({})).await);
    assert!(
        listed["beliefs"]
            .as_array()
            .expect("beliefs")
            .iter()
            .any(|b| b["id"] == id),
        "{listed}"
    );
    let card = success(&call(&client, "belief", json!({"id": id})).await);
    assert_eq!(card["id"], id, "{card}");
    assert_eq!(card["entrenchment"], "llm", "{card}");
    let prov = success(&call(&client, "provenance", json!({"id": id})).await);
    assert_eq!(prov["root"], id, "{prov}");
    assert_eq!(prov["derivations"][0]["sources"][0], ep["id"], "{prov}");
    let blast = success(&call(&client, "blast_radius", json!({"id": id})).await);
    assert_eq!(blast["target"]["id"], id, "{blast}");
    assert_eq!(blast["dependents"], json!([]), "{blast}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn log_file_writes_jsonl_for_tool_calls_recalls_and_writes() {
    let rig = Rig::with(Settings {
        actor: Some("agent:dogfood".to_string()),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_jsonl");
    setup(&rig, &db).await;

    let log_dir = tempfile::tempdir().expect("log dir");
    let log_path = log_dir.path().join("mcp.jsonl");
    let secret_belief = "SECRET_BELIEF_BODY_NEVER_IN_LOGS";
    let client = spawn_mcp_with(
        &rig,
        &db.name,
        &["--log-file", log_path.to_str().expect("utf8 path")],
        &[("RUST_LOG", "info")],
    )
    .await;

    let written = success(
        &call(
            &client,
            "assert",
            json!({"text": secret_belief, "visibility": "team"}),
        )
        .await,
    );
    let _ = success(&call(&client, "recall", json!({"text": "find my belief"})).await);
    let refused = call(
        &client,
        "assert",
        json!({"text": "not allowed", "method": "human-assertion"}),
    )
    .await;
    assert_eq!(error_code(&refused), "INVALID_INPUT");
    client.cancel().await.expect("client closes");

    let raw = std::fs::read_to_string(&log_path).expect("read jsonl log");
    assert!(
        !raw.contains(secret_belief),
        "belief text must not leak into JSONL logs: {raw}"
    );
    let records: Vec<serde_json::Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
        .collect();

    let write = records
        .iter()
        .find(|r| r["message"] == "mem.call" && r["fields"]["op"] == "assert")
        .expect("mem.call for assert");
    assert_eq!(write["fields"]["outcome"], "ok");
    assert_eq!(write["fields"]["run_id"], written["run_id"]);
    assert_eq!(write["span"]["database"], db.name.as_str());
    assert_eq!(write["span"]["actor"], "agent:dogfood");
    assert_eq!(write["span"]["tool"], "assert");

    let recall_event = records
        .iter()
        .find(|r| r["message"] == "mem.recall")
        .expect("mem.recall event");
    assert_eq!(recall_event["fields"]["ranking"], "similarity");
    assert_eq!(recall_event["fields"]["query_text"], "find my belief");
    assert_eq!(recall_event["fields"]["query_truncated"], false);
    assert_eq!(recall_event["span"]["tool"], "recall");

    let refused_call = records
        .iter()
        .find(|r| {
            r["message"] == "mcp.tool_call"
                && r["fields"]["tool"] == "assert"
                && r["fields"]["ok"] == false
        })
        .expect("refused mcp.tool_call");
    assert_eq!(refused_call["fields"]["error_code"], "INVALID_INPUT");
    assert_eq!(refused_call["fields"]["actor"], "agent:dogfood");
    assert_eq!(refused_call["fields"]["database"], db.name.as_str());
}

/// catches: what a check printed, secrets included, written to a log, at whatever level
/// the owner reads it.
#[tokio::test(flavor = "multi_thread")]
async fn the_output_of_a_check_is_never_logged() {
    let cwd = tempfile::tempdir().expect("cwd");
    let secret = "SECRET_CHECK_OUTPUT_NEVER_IN_LOGS";
    std::fs::write(cwd.path().join("out"), secret).expect("write the output");
    let rig = Rig::with(Settings {
        mcp: Some("allow_writes = true".to_string()),
        tables: format!(
            "\n[check.unit]\ncommand = [\"/bin/cat\", \"out\"]\ncwd = {}\n",
            toml_str(cwd.path().to_str().expect("utf-8 temp path"))
        ),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_check_log");
    setup(&rig, &db).await;
    let log = cwd.path().join("mcp.jsonl");
    let client = spawn_mcp_with(
        &rig,
        &db.name,
        &["--log-file", log.to_str().expect("utf8 path")],
        &[("RUST_LOG", "trace")],
    )
    .await;

    let checked = success(&call(&client, "check", json!({"name": "unit"})).await);
    assert_eq!(checked["output_tail"], secret, "{checked}");
    client.cancel().await.expect("client closes");

    let raw = std::fs::read_to_string(&log).expect("read jsonl log");
    assert!(raw.contains("mcp.tool_call"), "the log is written");
    let leaked: Vec<&str> = raw.lines().filter(|l| l.contains(secret)).collect();
    assert!(leaked.is_empty(), "{leaked:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn relative_log_file_refuses_startup_with_nothing_on_stdout() {
    let rig = Rig::new();
    let out = command(
        &rig,
        "unused_db",
        &["--log-file", "relative/mcp.jsonl"],
        &[],
    )
    .output()
    .await
    .expect("run gecko-mcp");
    assert!(!out.status.success(), "must refuse relative --log-file");
    assert!(
        out.stdout.is_empty(),
        "stdout must stay empty: {:?}",
        out.stdout
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--log-file"), "stderr: {stderr}");
}

/// One process that was started before there was a connection, a key or an approval. The
/// server refuses, redirects, answers and hangs up, in turn.
///
/// catches: a restart needed to see one of the three; a key in an answer, an error, a log
/// at its most talkative or a receipt; what was asked about in the log; a connection without
/// its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_process_sees_a_new_connection_and_never_tells_its_key() {
    use std::io::{BufRead, BufReader, Write};
    const KEY: &str = "k3y-that-nobody-may-see";
    let web = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = web.local_addr().expect("an address").port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&requests);
    std::thread::spawn(move || {
        for (n, stream) in web.incoming().enumerate() {
            let mut stream = stream.expect("a request");
            let head: Vec<String> = BufReader::new(&stream)
                .lines()
                .map(|line| line.expect("text"))
                .take_while(|line| !line.is_empty())
                .collect();
            kept.lock().unwrap().push(head.join("\n"));
            let status = [401, 302, 200].get(n);
            let answer = status.map(|status| {
                format!(
                    "HTTP/1.1 {status} X\r\nlocation: https://elsewhere.invalid/\r\n\
                     x-echo: {KEY}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
            });
            let answer = answer.unwrap_or_default();
            stream.write_all(answer.as_bytes()).expect("an answer");
        }
    });

    let rig = Rig::new();
    let db = TestDb::new("mcp_stdio_http");
    setup(&rig, &db).await;
    std::fs::write(
        rig.okf_dir.join("playbooks/calls.md"),
        "---\ntype: playbook\ntitle: calls\nengine: quickjs\n\
         scopes: [http:web, mem:observations]\n---\n\n# calls\n\n```javascript\n\
         const tried = [1, 2, 3, 4].map((n) => {\n\
           try { return http.get(\"web\", \"what-was-asked/\" + n, { query: { q: \"what-was-asked\" } }); } catch (e) { return String(e); }\n\
         });\n({ tried, seen: mem.observations() })\n```\n",
    )
    .expect("a playbook");
    sync_bundle(&db, &rig.okf_dir).await;
    let logs = tempfile::tempdir().expect("temp dir");
    let log = logs.path().join("mcp.jsonl");
    let client = spawn_mcp_with(
        &rig,
        &db.name,
        &["--log-file", log.to_str().expect("utf8 path")],
        &[("RUST_LOG", "trace")],
    )
    .await;
    let id = json!({ "concept_id": "playbooks/calls" });
    let web_permission = |playbook: &serde_json::Value| {
        let all = playbook["permissions"].as_array().expect("permissions");
        let web = all.iter().find(|p| p["scope"] == "http:web");
        web.expect("declared").clone()
    };

    let before = success(&call(&client, "playbook", id.clone()).await);
    assert_eq!(web_permission(&before)["reason"], "no-connection");
    assert!(before.get("program").is_none(), "{before}");

    let table = format!("\n[connection.web]\nurl = \"http://127.0.0.1:{port}\"\nevidence = true\n");
    std::fs::write(&rig.config, format!("{}{table}", rig.config_text)).expect("gecko.toml");
    gecko_runtime::private_file::check_private_dir(&rig.config_dir()).expect("a directory");
    gecko_runtime::private_file::create_private_file(
        &rig.config_dir().join("credentials.toml"),
        format!("[\"http://127.0.0.1:{port}\"]\nx-apikey = \"{KEY}\"\n").as_bytes(),
    )
    .expect("credentials");
    let shown = web_permission(&success(&call(&client, "playbook", id.clone()).await));
    assert_eq!(shown["reason"], "not-approved", "{shown}");
    assert_eq!(shown["connection"]["key"], true, "{shown}");

    // As a person does, from another process.
    let env = gecko_runtime::config::PathEnv {
        gecko_config_dir: Some(rig.config_dir().display().to_string()),
        ..Default::default()
    };
    let source = gecko_runtime::OwnerFiles::files(&rig.config, &env).expect("a source");
    gecko_runtime::GeckoRuntime::builder(rig.runtime().config().clone(), common::live_conn())
        .with_owner_files(source)
        .build()
        .database(db.name.clone())
        .set_playbook_permission(
            "playbooks/calls",
            "http:web",
            true,
            shown["review"].as_str(),
        )
        .await
        .expect("turn on");

    let run = success(&call(&client, "run", id).await);
    let output = &run["execution"]["output"];
    let tried = output["tried"].as_array().expect("four calls");
    assert_eq!(
        [
            &tried[0]["status"],
            &tried[1]["status"],
            &tried[2]["status"]
        ],
        [401, 302, 200],
        "{run}"
    );
    let lost = tried[3].as_str().expect("an error");
    assert!(lost.contains("may have been carried out"), "{lost}");
    assert_eq!(output["seen"].as_array().map(Vec::len), Some(1), "{run}");
    client.cancel().await.expect("client closes");

    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert!(requests.iter().all(|r| r.contains(KEY)), "{requests:?}");
    let log = std::fs::read_to_string(&log).expect("the log");
    let call = log.lines().find(|line| line.contains("http.call"));
    let call = call.expect("the calls are logged");
    assert!(call.contains("\"concept_id\""), "with the playbook: {call}");
    assert!(log.contains("\"TRACE\""), "at the level that was asked for");
    for (place, text) in [
        ("log", log),
        ("answer", run.to_string()),
        ("page", shown.to_string()),
    ] {
        // A dump of what was sent comes in rows, none of which has the whole key.
        let mut pieces = (0..=KEY.len() - 8).map(|at| &KEY[at..at + 8]);
        assert!(
            !pieces.any(|piece| text.contains(piece)),
            "the key is in the {place}"
        );
        let asked = place != "page" && text.contains("what-was-asked");
        assert!(!asked, "the request's address is in the {place}");
    }
}

/// catches: a file's text or a person's paths in the log; the folder's place on the computer in
/// an error that the program can pass on; an agent that cannot see where a folder is.
#[tokio::test(flavor = "multi_thread")]
async fn a_folders_files_and_place_are_not_told() {
    let rig = Rig::new();
    let db = TestDb::new("mcp_stdio_files");
    setup(&rig, &db).await;
    std::fs::write(
        rig.okf_dir.join("playbooks/reads.md"),
        "---\ntype: playbook\ntitle: reads\nengine: quickjs\nscopes: [files:notes]\n---\n\n\
         # reads\n\n```javascript\n\
         [\"name-of-a-note\", \"name-of-no-note\", \"../name-of-a-note\"].map((path) => {\n\
           try { return files.read(\"notes\", path).text; } catch (e) { return String(e); }\n\
         })\n```\n",
    )
    .expect("a playbook");
    sync_bundle(&db, &rig.okf_dir).await;
    let tmp = tempfile::tempdir().expect("temp dir");
    let place = tmp.path().join("place-of-notes");
    std::fs::create_dir(&place).expect("a folder");
    std::fs::write(place.join("name-of-a-note"), "text-of-a-note").expect("a note");
    let table = format!(
        "\n[folder.notes]\npath = {}\n",
        toml_str(place.to_str().unwrap())
    );
    std::fs::write(&rig.config, format!("{}{table}", rig.config_text)).expect("gecko.toml");

    let log = tmp.path().join("mcp.jsonl");
    let client = spawn_mcp_with(
        &rig,
        &db.name,
        &["--log-file", log.to_str().expect("utf8 path")],
        &[("RUST_LOG", "trace")],
    )
    .await;
    let id = json!({ "concept_id": "playbooks/reads" });
    let shown = success(&call(&client, "playbook", id.clone()).await);
    let shown = &shown["permissions"][0];
    let path = shown["folder"]["path"].as_str().expect("a path");
    assert!(path.ends_with("place-of-notes"), "{shown}");

    // As a person does, from another process.
    let env = gecko_runtime::config::PathEnv {
        gecko_config_dir: Some(rig.config_dir().display().to_string()),
        ..Default::default()
    };
    let source = gecko_runtime::OwnerFiles::files(&rig.config, &env).expect("a source");
    gecko_runtime::GeckoRuntime::builder(rig.runtime().config().clone(), common::live_conn())
        .with_owner_files(source)
        .build()
        .database(db.name.clone())
        .set_playbook_permission(
            "playbooks/reads",
            "files:notes",
            true,
            shown["review"].as_str(),
        )
        .await
        .expect("turn on");

    let run = success(&call(&client, "run", id).await);
    client.cancel().await.expect("client closes");
    let output = &run["execution"]["output"];
    assert_eq!(output[0], "text-of-a-note", "{run}");
    let error = |i: usize| output[i].as_str().expect("an error");
    assert!(error(1).contains("not found"), "{run}");
    assert!(error(2).contains("bad path"), "{run}");
    assert!(!run.to_string().contains("place-of-notes"), "{run}");

    let log = std::fs::read_to_string(&log).expect("the log");
    let calls = log.lines().filter(|line| line.contains("files.call"));
    assert_eq!(calls.count(), 3, "each call is logged");
    assert!(!log.contains("text-of-a-note"), "the text is in the log");
    assert!(!log.contains("name-of-"), "the path is in the log");
}
