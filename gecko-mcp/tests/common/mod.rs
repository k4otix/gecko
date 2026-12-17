//! Shared helpers for the `gecko-mcp` subprocess tests: a temp working directory with
//! a config and an OKF bundle, a database that deletes itself, and a client onto the
//! `gecko-mcp` binary.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::transport::TokioChildProcess;
use rmcp::{RoleClient, ServiceExt};
use serde_json::Value;

/// The live server every test reaches.
pub const LIVE: &str = "localhost:1729";

/// Connection settings onto the live server with the test credentials.
pub fn live_conn() -> ConnectionOpts {
    ConnectionOpts {
        address: Some(LIVE.to_string()),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }
}

/// A playbook that derives one belief with `text` and outputs its id.
fn derive_playbook(text: &str) -> String {
    format!(
        "---\ntype: playbook\ntitle: Rig derive\nengine: quickjs\nscopes: [mem:derive]\n---\n\n\
         # Rig derive\n\n```javascript\nconst b = mem.derive({}, []);\n({{ id: b.id }})\n```\n",
        serde_json::to_string(text).expect("a string serializes")
    )
}

/// A playbook that derives a belief as a human assertion.
const HUMAN_PLAYBOOK: &str = "---\ntype: playbook\ntitle: Claims a human said so\nengine: quickjs\n\
     scopes: [mem:derive]\n---\n\n# Claims a human said so\n\n```javascript\n\
     const b = mem.derive(\"a human said so\", [], { method: \"human-assertion\" });\n({ id: b.id })\n```\n";

/// A playbook whose script throws.
const FAILING_PLAYBOOK: &str = "---\ntype: playbook\ntitle: Always fails\nengine: quickjs\n---\n\n\
     # Always fails\n\n```javascript\nthrow new Error(\"boom\");\n```\n";

pub fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// What a rig's `gecko.toml` carries beyond the fixed `[typedb]` table.
pub struct Settings {
    /// The `[extensions] enabled` array, as TOML.
    pub extensions: String,
    /// `[identity] actor`, when set.
    pub actor: Option<String>,
    /// The `[semantic_index] dir` value as written, or `None` for the rig's absolute
    /// index directory.
    pub index_dir: Option<String>,
    /// The body of an `[mcp]` table, when there is one.
    pub mcp: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            extensions: "[]".to_string(),
            actor: None,
            index_dir: None,
            mcp: None,
        }
    }
}

/// A temp working directory: a config, a cache, the index directory and an OKF
/// bundle with two derive playbooks (`playbooks/first`, `playbooks/second`), one that
/// derives as a human assertion (`playbooks/human`) and one that throws
/// (`playbooks/fails`).
pub struct Rig {
    _tmp: tempfile::TempDir,
    pub config: PathBuf,
    pub config_text: String,
    pub cache: PathBuf,
    pub index_dir: PathBuf,
    pub okf_dir: PathBuf,
}

impl Rig {
    pub fn new() -> Rig {
        Rig::with(Settings::default())
    }

    pub fn with(settings: Settings) -> Rig {
        let tmp = tempfile::TempDir::new().expect("temp dir");
        let root = tmp.path().to_path_buf();
        let index_dir = root.join("idx");
        let dir = settings
            .index_dir
            .unwrap_or_else(|| toml_str(index_dir.to_str().expect("utf-8 temp path")));
        let mut text = format!(
            "[typedb]\nendpoint = \"{LIVE}\"\nmode = \"external\"\n\n\
             [extensions]\nenabled = {}\n\n\
             [semantic_index]\nenabled = true\ndir = {dir}\nembedder = \"stub\"\nbackend = \"hnsw\"\n",
            settings.extensions
        );
        if let Some(actor) = settings.actor {
            text.push_str(&format!("\n[identity]\nactor = {}\n", toml_str(&actor)));
        }
        if let Some(mcp) = settings.mcp {
            text.push_str(&format!("\n[mcp]\n{mcp}\n"));
        }
        let config = root.join("gecko.toml");
        std::fs::write(&config, &text).expect("write gecko.toml");
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let okf_dir = root.join("okf");
        std::fs::create_dir_all(okf_dir.join("playbooks")).expect("okf dir");
        std::fs::write(
            okf_dir.join("bundle.json"),
            serde_json::json!({ "name": "mcp-rig" }).to_string(),
        )
        .expect("write bundle.json");
        for (name, text) in [("first", "first claim"), ("second", "second claim")] {
            std::fs::write(
                okf_dir.join(format!("playbooks/{name}.md")),
                derive_playbook(text),
            )
            .expect("write playbook");
        }
        std::fs::write(okf_dir.join("playbooks/fails.md"), FAILING_PLAYBOOK)
            .expect("write failing playbook");
        std::fs::write(okf_dir.join("playbooks/human.md"), HUMAN_PLAYBOOK)
            .expect("write human playbook");
        Rig {
            _tmp: tmp,
            config,
            config_text: text,
            cache,
            index_dir,
            okf_dir,
        }
    }

    pub fn index_file(&self, db: &str) -> PathBuf {
        self.index_dir.join(format!("{db}.hnsw"))
    }

    /// An in-process runtime over the rig's own config.
    pub fn runtime(&self) -> GeckoRuntime {
        let cfg = GeckoConfig::parse(&self.config_text, &self.config).expect("rig config parses");
        GeckoRuntime::new(cfg, live_conn())
    }
}

/// A uniquely named database on the live server that deletes itself when dropped.
pub struct TestDb {
    pub name: String,
}

impl TestDb {
    pub fn new(prefix: &str) -> TestDb {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        TestDb {
            name: format!("{prefix}_{ts}_{}_{seq}", std::process::id()),
        }
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let name = self.name.clone();
        // A fresh runtime on its own thread: this may drop inside a test runtime.
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let rt = GeckoRuntime::new(GeckoConfig::default(), live_conn());
                let _ = rt.drop_database(&name).await;
            });
        })
        .join();
    }
}

/// Initializes `db`'s schema and syncs the rig's bundle into it, in process, with no
/// extension and no semantic index, so the setup takes no index lock.
pub async fn setup(rig: &Rig, db: &TestDb) {
    let rt = GeckoRuntime::new(GeckoConfig::default(), live_conn());
    let handle = rt.database(db.name.clone());
    handle.schema_init(None).await.expect("schema-init");
    handle.sync_okf(&rig.okf_dir).await.expect("sync");
}

/// Syncs the bundle at `bundle` into `db`, in process, as [`setup`] does.
pub async fn sync_bundle(db: &TestDb, bundle: &std::path::Path) {
    let rt = GeckoRuntime::new(GeckoConfig::default(), live_conn());
    rt.database(db.name.clone())
        .sync_okf(bundle)
        .await
        .expect("sync");
}

/// The `gecko-mcp` binary with the rig's config and cache, `db`, `args` and `env`.
/// The parent's `GECKO_TYPEDB_PASSWORD` is never inherited, and the child logs only
/// warnings.
pub fn command(
    rig: &Rig,
    db: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko-mcp"));
    cmd.arg("--config")
        .arg(&rig.config)
        .arg("--database")
        .arg(db)
        .args(args)
        .env("GECKO_CACHE_DIR", &rig.cache)
        .env("RUST_LOG", "warn")
        .env_remove("GECKO_TYPEDB_PASSWORD");
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd
}

/// A client onto a `gecko-mcp` child serving `db` with the rig's config.
pub async fn spawn_mcp(
    rig: &Rig,
    db: &str,
    extra_env: &[(&str, &str)],
) -> RunningService<RoleClient, ()> {
    spawn_mcp_with(rig, db, &[], extra_env).await
}

/// [`spawn_mcp`] with extra command-line arguments.
pub async fn spawn_mcp_with(
    rig: &Rig,
    db: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> RunningService<RoleClient, ()> {
    let transport =
        TokioChildProcess::new(command(rig, db, args, extra_env)).expect("spawn gecko-mcp");
    ().serve(transport).await.expect("client connects")
}

pub async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> CallToolResult {
    let args = arguments.as_object().expect("an object").clone();
    client
        .call_tool(CallToolRequestParams::new(name).with_arguments(args))
        .await
        .expect("a tool result")
}

/// The JSON text body of a failed tool result.
pub fn error_body(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = &result.content[0].as_text().expect("text content").text;
    serde_json::from_str(text).expect("json text")
}

/// The `error.code` of a failed tool result.
pub fn error_code(result: &CallToolResult) -> String {
    let body = error_body(result);
    body["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error code: {body}"))
        .to_string()
}

/// The structured content of a successful tool result.
pub fn success(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(false), "{result:?}");
    result
        .structured_content
        .clone()
        .unwrap_or_else(|| panic!("no structured content: {result:?}"))
}

/// The bytes of `path`, read fresh.
pub fn bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"))
}
