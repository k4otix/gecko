//! The memory write tools over an in-process transport, against live TypeDB
//! (`localhost:1729`): each tool's success shape in one session run, the
//! entrenchment refusals an agent meets, and an index note on a write. Each test
//! uses a throwaway database; the real `gecko` database is never reached.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_mcp::{GeckoMcp, ToolPolicy};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{
    ConnectionOpts, DerivationMethod, DeriveOpts, GeckoConfig, GeckoRuntime, ProvenanceSource,
    TlsMode,
};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};

const LIVE: &str = "127.0.0.1:1729";

/// A uniquely named database that deletes itself when dropped.
struct TestDb(String);

impl TestDb {
    fn new(prefix: &str) -> TestDb {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        TestDb(format!("{prefix}_{ts}_{}", std::process::id()))
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let _ = runtime_at(None).drop_database(&name).await;
            });
        })
        .join();
    }
}

/// A runtime whose semantic index, when `dir` is given, is enabled with the stub
/// embedder and keeps its files there.
fn runtime_at(dir: Option<&Path>) -> GeckoRuntime {
    let semantic_index = match dir {
        Some(dir) => SemanticIndexConfig {
            enabled: true,
            dir: Some(dir.display().to_string()),
            embedder: "stub".to_string(),
            ..SemanticIndexConfig::default()
        },
        None => SemanticIndexConfig::default(),
    };
    GeckoRuntime::new(
        GeckoConfig {
            semantic_index,
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

fn writes() -> ToolPolicy {
    ToolPolicy::new(false, true, Vec::new(), NonZeroUsize::new(4).unwrap()).unwrap()
}

async fn connect(server: GeckoMcp) -> RunningService<RoleClient, ()> {
    let (server_half, client_half) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(server_half).await.expect("server starts");
        let _ = running.waiting().await;
    });
    ().serve(client_half).await.expect("client connects")
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> CallToolResult {
    client
        .call_tool(
            CallToolRequestParams::new(name)
                .with_arguments(arguments.as_object().expect("an object").clone()),
        )
        .await
        .expect("a tool result")
}

fn success(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(false), "{result:?}");
    result
        .structured_content
        .clone()
        .expect("structured content")
}

fn error_code(result: &CallToolResult) -> String {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = &result.content[0].as_text().expect("text").text;
    let body: Value = serde_json::from_str(text).expect("json");
    body["error"]["code"].as_str().expect("a code").to_string()
}

/// A server on a fresh database with its schema, and a client onto it.
async fn serve(rt: &GeckoRuntime, db: &TestDb) -> RunningService<RoleClient, ()> {
    let handle = rt.database(db.0.clone());
    handle.schema_init(None).await.expect("schema");
    connect(GeckoMcp::new(handle, writes())).await
}

/// A human-stated belief written under the server's actor, outside MCP.
async fn human_belief(rt: &GeckoRuntime, db: &TestDb) -> String {
    rt.database(db.0.clone())
        .mem_session()
        .derive(DeriveOpts {
            visibility: None,
            text: "a human said so".into(),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.9),
            valid_from: None,
            valid_to: None,
            source: ProvenanceSource::Manual,
        })
        .await
        .expect("derive")
        .id
}

fn keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

#[tokio::test(flavor = "multi_thread")]
async fn each_write_tool_round_trips() {
    let db = TestDb::new("mcp_writes_round");
    let rt = runtime_at(None);
    let client = serve(&rt, &db).await;

    let ep = success(&call(&client, "remember", json!({"text": "saw a beacon"})).await);
    assert_eq!(keys(&ep), ["actor", "database", "id", "run_id"]);
    let run_id = ep["run_id"].clone();
    let mine = success(
        &call(
            &client,
            "derive",
            json!({"text": "host a is compromised", "evidence": [ep["id"]], "confidence": 0.5}),
        )
        .await,
    );
    assert_eq!(mine["run_id"], run_id);
    let replaced = success(
        &call(
            &client,
            "supersede",
            json!({"old": mine["id"], "text": "host a was compromised", "mode": "correction"}),
        )
        .await,
    );
    assert_eq!(
        keys(&replaced),
        ["actor", "database", "id", "mode", "run_id"]
    );
    assert_eq!(replaced["mode"], "correction");

    let tool = success(
        &call(
            &client,
            "derive",
            json!({"text": "port 22 open", "method": "external-tool", "confidence": 0.9}),
        )
        .await,
    );
    let revised = success(
        &call(
            &client,
            "supersede",
            json!({"old": tool["id"], "text": "port 22 closed", "method": "external-tool",
                   "mode": "correction"}),
        )
        .await,
    );
    let contest = success(
        &call(
            &client,
            "contest",
            json!({"claims": [replaced["id"], revised["id"]]}),
        )
        .await,
    );
    assert_eq!(keys(&contest), ["actor", "anomaly", "database", "run_id"]);
    let rests = success(
        &call(
            &client,
            "rests_on",
            json!({"resting": revised["id"], "assumptions": [replaced["id"]]}),
        )
        .await,
    );
    assert_eq!(rests["assumptions"], json!([replaced["id"]]));
    let gone = success(
        &call(
            &client,
            "retract",
            json!({"id": replaced["id"], "reason": "cleaned"}),
        )
        .await,
    );
    assert_eq!(
        keys(&gone),
        ["actor", "blast_radius", "database", "id", "run_id"]
    );
    assert_eq!(gone["blast_radius"], json!([revised["id"]]));
    for result in [&mine, &replaced, &tool, &revised, &contest, &rests, &gone] {
        assert_eq!(result["run_id"], run_id);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_method_cannot_replace_a_tool_derived_belief() {
    let db = TestDb::new("mcp_writes_tool");
    let rt = runtime_at(None);
    let client = serve(&rt, &db).await;
    let tool = success(
        &call(
            &client,
            "derive",
            json!({"text": "port 22 open", "method": "external-tool"}),
        )
        .await,
    );
    let refused = call(
        &client,
        "supersede",
        json!({"old": tool["id"], "text": "closed"}),
    )
    .await;
    assert_eq!(error_code(&refused), "ENTRENCHMENT_VIOLATION");
}

#[tokio::test(flavor = "multi_thread")]
async fn supersede_of_a_user_stated_belief_is_refused() {
    let db = TestDb::new("mcp_writes_sup");
    let rt = runtime_at(None);
    let client = serve(&rt, &db).await;
    let held = human_belief(&rt, &db).await;
    for method in ["llm-synthesis", "external-tool"] {
        let result = call(
            &client,
            "supersede",
            json!({"old": held, "text": "an agent disagrees", "method": method}),
        )
        .await;
        assert_eq!(error_code(&result), "ENTRENCHMENT_VIOLATION", "{method}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn retract_of_a_user_stated_belief_is_refused() {
    let db = TestDb::new("mcp_writes_ret");
    let rt = runtime_at(None);
    let client = serve(&rt, &db).await;
    let held = human_belief(&rt, &db).await;
    let result = call(&client, "retract", json!({"id": held})).await;
    assert_eq!(error_code(&result), "ENTRENCHMENT_VIOLATION");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsaved_derive_carries_its_note() {
    let db = TestDb::new("mcp_writes_note");
    let idx = tempfile::tempdir().unwrap();
    let holder = runtime_at(Some(idx.path()));
    let handle = holder.database(db.0.clone());
    handle.schema_init(None).await.expect("schema");
    // The holder's write opens and locks `<db>.hnsw`.
    handle
        .mem_session()
        .remember(gecko_runtime::RememberOpts {
            text: "first".into(),
            event_time: None,
            source: ProvenanceSource::Manual,
        })
        .await
        .expect("remember");

    let other = Arc::new(runtime_at(Some(idx.path())));
    let client = connect(GeckoMcp::new(other.database(db.0.clone()), writes())).await;
    let result = success(&call(&client, "derive", json!({"text": "second"})).await);
    let notes = result["notes"].as_array().expect("notes");
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap().contains("kept in memory only")),
        "{result}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_read_tools_answer() {
    let rt = runtime_at(None);
    let db = TestDb::new("mcp_reads_inproc");
    let client = serve(&rt, &db).await;
    let derived = success(
        &call(
            &client,
            "derive",
            json!({"text": "the sky is blue", "method": "external-tool"}),
        )
        .await,
    );
    let id = derived["id"].clone();

    let listed = success(&call(&client, "beliefs", json!({"limit": 5})).await);
    assert_eq!(listed["beliefs"][0]["id"], id, "{listed}");
    assert_eq!(listed["has_more"], false, "{listed}");
    let card = success(&call(&client, "belief", json!({"id": id})).await);
    assert_eq!(card["entrenchment"], "tool-derived", "{card}");
    let prov = success(&call(&client, "provenance", json!({"id": id, "max_depth": 0})).await);
    assert_eq!(prov["root"], id, "{prov}");
    let blast = success(&call(&client, "blast_radius", json!({"id": id})).await);
    assert_eq!(blast["dependents"], json!([]), "{blast}");
    assert_eq!(blast["target"]["state"], "asserted", "{blast}");

    let missing = call(
        &client,
        "belief",
        json!({"id": "mem/bel/01NOTHINGHERE0000000000000"}),
    )
    .await;
    assert_eq!(error_code(&missing), "NOT_FOUND");
    let bad = call(&client, "beliefs", json!({"state": "Asserted"})).await;
    assert_eq!(error_code(&bad), "INVALID_INPUT");
}

#[tokio::test(flavor = "multi_thread")]
async fn derive_and_supersede_take_visibility() {
    let db = TestDb::new("mcp_writes_vis");
    let rt = runtime_at(None);
    let client = serve(&rt, &db).await;
    let tools = client.list_all_tools().await.expect("tools/list");
    for name in ["derive", "supersede"] {
        let tool = tools.iter().find(|t| t.name == name).expect("listed");
        assert!(
            tool.input_schema["properties"].get("visibility").is_some(),
            "{name} lists visibility"
        );
    }

    let derived = success(
        &call(
            &client,
            "derive",
            json!({"text": "the gateway is patched", "visibility": "team"}),
        )
        .await,
    );
    let id = derived["id"].as_str().expect("an id").to_string();
    let superseded = success(
        &call(
            &client,
            "supersede",
            json!({"old": id, "text": "patched and rebooted", "visibility": null,
                   "mode": "correction"}),
        )
        .await,
    );
    let successor = superseded["id"].as_str().expect("an id").to_string();
    let team = success(
        &call(
            &client,
            "beliefs",
            json!({"visibility": "team", "state": "asserted"}),
        )
        .await,
    );
    let ids: Vec<&str> = team["beliefs"]
        .as_array()
        .expect("beliefs")
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![successor.as_str()], "{team}");

    let narrowed = call(
        &client,
        "supersede",
        json!({"old": successor, "text": "kept to myself", "visibility": "private",
               "mode": "correction"}),
    )
    .await;
    assert_eq!(error_code(&narrowed), "INVALID_INPUT");
    let bad = call(
        &client,
        "supersede",
        json!({"old": successor, "text": "x", "visibility": "public"}),
    )
    .await;
    assert_eq!(error_code(&bad), "INVALID_INPUT");
    let widened = success(
        &call(
            &client,
            "supersede",
            json!({"old": successor, "text": "for everyone", "visibility": "shared",
                   "mode": "correction"}),
        )
        .await,
    );
    let shared = success(
        &call(
            &client,
            "beliefs",
            json!({"visibility": "shared", "state": "asserted"}),
        )
        .await,
    );
    assert_eq!(shared["beliefs"][0]["id"], widened["id"], "{shared}");

    let bad = call(
        &client,
        "derive",
        json!({"text": "x", "visibility": "public"}),
    )
    .await;
    assert_eq!(error_code(&bad), "INVALID_INPUT");
}
