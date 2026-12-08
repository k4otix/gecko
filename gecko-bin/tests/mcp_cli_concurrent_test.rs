//! A `gecko` CLI run beside a live in-process MCP session on the same database,
//! against live TypeDB (`localhost:1729`): the session's runtime holds the index
//! lock, so the CLI run commits its belief but leaves the index file alone, while
//! the holder keeps saving. The session's `recall` sees the CLI run's belief with
//! no restart, and records its retrieval as a tool's. Runs beyond the permit count
//! wait and all complete.
//! Each test uses throwaway databases; the real `gecko` database is never reached.

use std::path::{Path, PathBuf};

use gecko_mcp::{GeckoMcp, McpConfig, ToolPolicy, validate_startup};
use gecko_runtime::config::PathEnv;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};

#[allow(dead_code)]
mod common;
use common::TestDb;

/// A playbook that derives one belief with `text` and outputs its id.
fn derive_playbook(text: &str) -> String {
    format!(
        "---\ntype: playbook\ntitle: Rig derive\nengine: quickjs\nscopes: [mem:derive]\n---\n\n\
         # Rig derive\n\n```javascript\nconst b = mem.derive({}, []);\n({{ id: b.id }})\n```\n",
        serde_json::to_string(text).expect("a string serializes")
    )
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// A temp working directory: a config with an absolute index directory, a cache
/// for the CLI child, and an OKF bundle with two derive playbooks.
struct Rig {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    config_text: String,
    cache: PathBuf,
    index_dir: PathBuf,
    okf_dir: PathBuf,
}

impl Rig {
    /// A rig whose config ends with `extra` (TOML tables appended verbatim).
    fn with(extra: &str) -> Rig {
        let tmp = tempfile::TempDir::new().expect("temp dir");
        let root = tmp.path();
        let index_dir = root.join("idx");
        let config = root.join("gecko.toml");
        let config_text = format!(
            "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
             [extensions]\nenabled = []\n\n\
             [semantic_index]\nenabled = true\ndir = {}\nembedder = \"stub\"\nbackend = \"hnsw\"\n{extra}",
            toml_str(index_dir.to_str().expect("utf-8 temp path"))
        );
        std::fs::write(&config, &config_text).expect("write gecko.toml");
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let okf_dir = root.join("okf");
        std::fs::create_dir_all(okf_dir.join("playbooks")).expect("okf dir");
        std::fs::write(
            okf_dir.join("bundle.json"),
            json!({ "name": "mcp-cli-rig" }).to_string(),
        )
        .expect("write bundle.json");
        for (name, text) in [("first", "first claim"), ("second", "second claim")] {
            std::fs::write(
                okf_dir.join(format!("playbooks/{name}.md")),
                derive_playbook(text),
            )
            .expect("write playbook");
        }
        Rig {
            _tmp: tmp,
            config,
            config_text,
            cache,
            index_dir,
            okf_dir,
        }
    }

    fn index_file(&self, db: &str) -> PathBuf {
        self.index_dir.join(format!("{db}.hnsw"))
    }

    /// The rig's config as the in-process runtime reads it.
    fn gecko_config(&self) -> GeckoConfig {
        GeckoConfig::parse(&self.config_text, &self.config).expect("rig config parses")
    }

    /// The tool policy the rig's `[mcp]` table validates to.
    fn policy(&self) -> ToolPolicy {
        let mcp = McpConfig::parse(&self.config_text, &self.config).expect("[mcp] parses");
        validate_startup(&self.gecko_config(), &mcp, &PathEnv::default())
            .expect("the rig's paths are absolute")
    }
}

/// Runs the `gecko` binary with the rig's config and cache against `db`, with
/// `--json` first when `json`, returning its status, stdout and stderr apart.
async fn gecko(rig: &Rig, db: &str, json: bool, args: &[&str]) -> (bool, String, String) {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko"));
    cmd.env_remove("GECKO_TYPEDB_PASSWORD");
    if json {
        cmd.arg("--json");
    }
    let out = cmd
        .arg("--config")
        .arg(&rig.config)
        .arg("--database")
        .arg(db)
        .args(args)
        .env("GECKO_CACHE_DIR", &rig.cache)
        .output()
        .await
        .expect("spawn gecko");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Initializes `db`'s schema and syncs the rig's bundle into it through the CLI.
async fn setup(rig: &Rig, db: &str) {
    let okf = rig.okf_dir.to_str().expect("utf-8 temp path");
    for args in [&["schema-init"][..], &["sync", okf][..]] {
        let (ok, stdout, stderr) = gecko(rig, db, false, args).await;
        assert!(ok, "gecko {args:?} failed:\n{stdout}{stderr}");
    }
}

/// The titles of every belief in `db`, read through `gecko --json query`.
async fn belief_titles(rig: &Rig, db: &str) -> Vec<String> {
    let (ok, stdout, stderr) = gecko(
        rig,
        db,
        true,
        &["query", "match $b isa belief, has title $t; select $t;"],
    )
    .await;
    assert!(ok, "query failed:\n{stdout}{stderr}");
    let doc: Value = serde_json::from_str(stdout.trim()).expect("query JSON");
    doc["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("rows: {doc}"))
        .iter()
        .map(|r| r["t"]["value"].as_str().expect("a title").to_string())
        .collect()
}

/// A client onto an in-process `GeckoMcp` serving `db` with the rig's config.
async fn serve(rig: &Rig, db: &str) -> RunningService<RoleClient, ()> {
    let runtime = GeckoRuntime::new(
        rig.gecko_config(),
        ConnectionOpts {
            address: Some("localhost:1729".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    let server = GeckoMcp::new(runtime.database(db.to_string()), rig.policy());
    let (server_half, client_half) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(server_half).await.expect("server starts");
        let _ = running.waiting().await;
    });
    ().serve(client_half).await.expect("client connects")
}

async fn run(client: &RunningService<RoleClient, ()>, concept_id: &str) -> CallToolResult {
    let args = json!({ "concept_id": concept_id })
        .as_object()
        .expect("an object")
        .clone();
    client
        .call_tool(CallToolRequestParams::new("run").with_arguments(args))
        .await
        .expect("a tool result")
}

async fn recall(client: &RunningService<RoleClient, ()>, args: Value) -> CallToolResult {
    let args = args.as_object().expect("an object").clone();
    client
        .call_tool(CallToolRequestParams::new("recall").with_arguments(args))
        .await
        .expect("a tool result")
}

/// The texts a successful recall returned.
fn recalled_texts(result: &CallToolResult) -> Vec<String> {
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let body = result
        .structured_content
        .as_ref()
        .unwrap_or_else(|| panic!("no structured content: {result:?}"));
    body["chunks"]
        .as_array()
        .unwrap_or_else(|| panic!("chunks: {body}"))
        .iter()
        .map(|c| c["text"].as_str().expect("a text").to_string())
        .collect()
}

/// The structured content of a successful tool result.
fn success(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(false), "{result:?}");
    let body = result
        .structured_content
        .clone()
        .unwrap_or_else(|| panic!("no structured content: {result:?}"));
    assert_eq!(body["execution"]["success"], true, "{body}");
    body
}

fn bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cli_run_beside_an_mcp_session_never_overwrites_the_index() {
    let rig = Rig::with("");
    let db = TestDb::new("mcp_cli");
    setup(&rig, &db.name).await;
    let client = serve(&rig, &db.name).await;

    success(&run(&client, "playbooks/first").await);
    let file = rig.index_file(&db.name);
    let saved = bytes(&file);

    let (ok, stdout, stderr) = gecko(&rig, &db.name, false, &["run", "playbooks/second"]).await;
    assert!(ok, "{stdout}{stderr}");
    let note = format!(
        "note: index changes for '{}' were kept in memory only: another runtime holds its lock",
        db.name
    );
    assert!(stderr.contains(&note), "{stderr}");
    assert_eq!(bytes(&file), saved, "the CLI run left the index file alone");

    let titles = belief_titles(&rig, &db.name).await;
    for text in ["first claim", "second claim"] {
        assert!(titles.iter().any(|t| t == text), "{text}: {titles:?}");
    }

    success(&run(&client, "playbooks/first").await);
    assert_ne!(bytes(&file), saved, "the lock holder still saves");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_recall_sees_a_cli_run_without_a_restart() {
    let rig = Rig::with("");
    let db = TestDb::new("mcp_recall");
    setup(&rig, &db.name).await;
    let client = serve(&rig, &db.name).await;
    success(&run(&client, "playbooks/first").await);

    let before = recalled_texts(&recall(&client, json!({"text": "second claim"})).await);
    assert!(!before.contains(&"second claim".to_string()), "{before:?}");

    let (ok, stdout, stderr) = gecko(&rig, &db.name, false, &["run", "playbooks/second"]).await;
    assert!(ok, "{stdout}{stderr}");

    let after = recalled_texts(&recall(&client, json!({"text": "second claim"})).await);
    assert!(after.contains(&"second claim".to_string()), "{after:?}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_recall_records_a_tool_retrieval() {
    let rig = Rig::with("");
    let db = TestDb::new("mcp_recall_rec");
    setup(&rig, &db.name).await;
    let client = serve(&rig, &db.name).await;
    success(&run(&client, "playbooks/first").await);

    let result = recall(&client, json!({"text": "first claim"})).await;
    assert_eq!(recalled_texts(&result), vec!["first claim".to_string()]);
    let run_id = result.structured_content.as_ref().unwrap()["run_id"]
        .as_str()
        .expect("a run id")
        .to_string();
    let tql = format!(
        "match $re isa retrieval-event; $run isa doc-run, has run-id \"{run_id}\"; \
         source-link (memory: $re, origin: $run), has origin-kind $k; select $k;"
    );
    let (ok, stdout, stderr) = gecko(&rig, &db.name, true, &["query", &tql]).await;
    assert!(ok, "query failed:\n{stdout}{stderr}");
    let doc: Value = serde_json::from_str(stdout.trim()).expect("query JSON");
    let kinds: Vec<&str> = doc["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("rows: {doc}"))
        .iter()
        .map(|r| r["k"]["value"].as_str().expect("a kind"))
        .collect();
    assert_eq!(kinds, vec!["tool"], "{doc}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_beyond_the_permit_count_wait_and_all_complete() {
    let rig = Rig::with("\n[mcp]\nmax_concurrent_runs = 1\n");
    assert_eq!(rig.policy().max_concurrent_runs().get(), 1);
    let db = TestDb::new("mcp_permits");
    setup(&rig, &db.name).await;
    let client = serve(&rig, &db.name).await;

    let (first, second) = tokio::join!(
        run(&client, "playbooks/first"),
        run(&client, "playbooks/second")
    );
    let (first, second) = (success(&first), success(&second));
    let ids = (
        first["run_id"].as_str().expect("a run id"),
        second["run_id"].as_str().expect("a run id"),
    );
    assert_ne!(ids.0, ids.1, "{first}\n{second}");

    let titles = belief_titles(&rig, &db.name).await;
    for text in ["first claim", "second claim"] {
        assert!(titles.iter().any(|t| t == text), "{text}: {titles:?}");
    }
    client.cancel().await.expect("client closes");
}
