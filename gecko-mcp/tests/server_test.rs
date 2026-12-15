//! The server over an in-process transport, with no TypeDB: every call here either
//! lists tools or fails before it reaches the database.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use gecko_mcp::{GeckoMcp, ToolPolicy};
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
use rmcp::model::{CallToolRequestParams, CallToolResult, JsonObject, Tool};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};

fn policy() -> ToolPolicy {
    policy_with(false, Vec::new(), 4)
}

fn policy_with(allow_query: bool, sync_roots: Vec<PathBuf>, runs: usize) -> ToolPolicy {
    ToolPolicy::new(
        allow_query,
        false,
        sync_roots,
        NonZeroUsize::new(runs).unwrap(),
    )
    .expect("a valid policy")
}

fn writes_policy() -> ToolPolicy {
    ToolPolicy::new(false, true, Vec::new(), NonZeroUsize::new(4).unwrap()).expect("a valid policy")
}

const WRITES: [&str; 6] = gecko_mcp::WRITE_TOOLS;

fn query_policy() -> ToolPolicy {
    policy_with(true, Vec::new(), 4)
}

fn server(policy: ToolPolicy) -> GeckoMcp {
    let rt = GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    GeckoMcp::new(rt.database("mcp_unit"), policy)
}

async fn connect(server: GeckoMcp) -> RunningService<RoleClient, ()> {
    let (server_half, client_half) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(server_half).await.expect("server starts");
        let _ = running.waiting().await;
    });
    ().serve(client_half).await.expect("client connects")
}

async fn serve(policy: ToolPolicy) -> RunningService<RoleClient, ()> {
    connect(server(policy)).await
}

fn args(value: Value) -> JsonObject {
    value.as_object().expect("an object").clone()
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> CallToolResult {
    client
        .call_tool(CallToolRequestParams::new(name).with_arguments(args(arguments)))
        .await
        .expect("a tool result")
}

/// The `error` envelope of a failed tool result.
fn envelope(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = &result.content[0].as_text().expect("text content").text;
    let body: Value = serde_json::from_str(text).expect("json text");
    body["error"].clone()
}

async fn tools(client: &RunningService<RoleClient, ()>) -> Vec<Tool> {
    client.list_all_tools().await.expect("tools/list")
}

async fn names(client: &RunningService<RoleClient, ()>) -> BTreeSet<String> {
    tools(client)
        .await
        .into_iter()
        .map(|t| t.name.to_string())
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The tools every policy lists, with `extra`.
fn always(extra: &[&str]) -> BTreeSet<String> {
    let mut names = set(&["recall", "status", "run"]);
    names.extend(set(&READS));
    names.extend(set(extra));
    names
}

const READS: [&str; 6] = [
    "playbooks",
    "playbook",
    "beliefs",
    "belief",
    "provenance",
    "blast_radius",
];

fn assert_invalid_arguments(result: &CallToolResult) -> String {
    let error = envelope(result);
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "arguments", "{error}");
    error["message"].as_str().expect("a message").to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_policy_lists_recall_run_and_status() {
    let client = serve(policy()).await;
    assert_eq!(names(&client).await, always(&[]));
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_query_lists_query() {
    let client = serve(query_policy()).await;
    assert_eq!(names(&client).await, always(&["query"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_roots_list_sync() {
    let dir = tempfile::tempdir().unwrap();
    let client = serve(policy_with(
        false,
        vec![dir.path().canonicalize().unwrap()],
        4,
    ))
    .await;
    assert_eq!(names(&client).await, always(&["sync"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_tool_is_refused_at_dispatch() {
    let client = serve(policy()).await;
    let outcome = client
        .call_tool(
            CallToolRequestParams::new("query")
                .with_arguments(args(json!({"tql": "match $x isa thing;"}))),
        )
        .await;
    assert!(outcome.is_err(), "{outcome:?}");
    for tool in WRITES {
        let outcome = client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(args(minimal(tool))))
            .await;
        assert!(outcome.is_err(), "{tool}: {outcome:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_fields_are_refused() {
    let client = serve(policy()).await;
    let result = call(
        &client,
        "run",
        json!({"concept_id": "p", "actor": "mallory"}),
    )
    .await;
    let message = assert_invalid_arguments(&result);
    assert!(message.contains("actor"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn non_object_args_are_refused() {
    let client = serve(policy()).await;
    let result = call(&client, "run", json!({"concept_id": "p", "args": [1]})).await;
    assert_invalid_arguments(&result);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zero_limit_is_refused() {
    let client = serve(query_policy()).await;
    let result = call(
        &client,
        "query",
        json!({"tql": "match $x isa thing;", "limit": 0}),
    )
    .await;
    assert_invalid_arguments(&result);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_required_field_is_refused() {
    let client = serve(policy()).await;
    let result = call(&client, "run", json!({})).await;
    let message = assert_invalid_arguments(&result);
    assert!(message.contains("concept_id"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_listed_schema_is_the_typed_one() {
    let client = serve(policy()).await;
    let run = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "run")
        .expect("run is listed");
    let schema = Value::Object((*run.input_schema).clone());
    let required = schema["required"].as_array().expect("required");
    assert!(required.contains(&json!("concept_id")), "{schema}");
    assert_eq!(schema["additionalProperties"], json!(false), "{schema}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_query_limit_schema_carries_its_range() {
    let client = serve(query_policy()).await;
    let query = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "query")
        .expect("query is listed");
    let schema = Value::Object((*query.input_schema).clone());
    let limit = &schema["properties"]["limit"];
    assert_eq!(limit["maximum"], json!(1000), "{schema}");
    assert_eq!(limit["minimum"], json!(1), "{schema}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_names_its_roots_and_asks_for_an_absolute_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let client = serve(policy_with(false, vec![root.clone()], 4)).await;
    let info = client.peer_info().expect("the server introduced itself");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(
        instructions.contains(root.to_str().unwrap()),
        "{instructions}"
    );
    let sync = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "sync")
        .expect("sync is listed");
    let schema = Value::Object((*sync.input_schema).clone());
    let described = schema["properties"]["bundle_path"]["description"]
        .as_str()
        .expect("bundle_path is described");
    assert!(described.contains("absolute"), "{described}");
    assert!(described.contains("sync roots"), "{described}");

    let result = call(&client, "sync", json!({"bundle_path": "relative"})).await;
    let message = envelope(&result)["message"].as_str().unwrap().to_string();
    assert!(message.contains("absolute"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn instructions_state_the_agent_tier_rule_under_every_policy() {
    let client = serve(policy()).await;
    let info = client.peer_info().expect("the server introduced itself");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(instructions.contains("llm-synthesis"), "{instructions}");
    assert!(
        instructions.contains("by a tool or by a playbook `run` starts"),
        "{instructions}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_run_tool_says_its_writes_are_capped() {
    let client = serve(policy()).await;
    let run = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "run")
        .expect("run is listed");
    let described = run.description.as_deref().unwrap_or_default();
    assert!(described.contains("entrenchment"), "{described}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_instructions_name_no_roots_without_sync() {
    let client = serve(policy()).await;
    let info = client.peer_info().expect("the server introduced itself");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(!instructions.contains("`sync`"), "{instructions}");
    assert!(!instructions.contains("sync roots"), "{instructions}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_waits_for_a_permit() {
    let server = server(policy_with(false, Vec::new(), 1));
    let held = server
        .run_permits()
        .acquire_owned()
        .await
        .expect("the semaphore is open");
    let client = connect(server).await;
    let peer = client.peer().clone();
    let pending = tokio::spawn(async move {
        peer.call_tool(
            CallToolRequestParams::new("run").with_arguments(args(json!({"concept_id": "p"}))),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!pending.is_finished(), "the run did not wait for a permit");
    drop(held);
    let result = tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .expect("the run resolves once the permit is free")
        .expect("the task completes")
        .expect("a tool result");
    assert_eq!(envelope(&result)["code"], "TYPEDB_UNREACHABLE");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_over_the_ceiling_is_a_tool_error() {
    let client = serve(query_policy()).await;
    let result = call(
        &client,
        "query",
        json!({"tql": "match $x isa thing;", "limit": 1001}),
    )
    .await;
    let error = envelope(&result);
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "limit", "{error}");
    assert!(
        error["message"].as_str().unwrap().contains("1000"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_refuses_a_forged_actor() {
    let client = serve(policy()).await;
    let result = call(&client, "recall", json!({"text": "x", "actor": "root"})).await;
    let message = assert_invalid_arguments(&result);
    assert!(message.contains("actor"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_refuses_zero_max_chunks() {
    let client = serve(policy()).await;
    let result = call(&client, "recall", json!({"text": "x", "max_chunks": 0})).await;
    assert_invalid_arguments(&result);
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_refuses_a_malformed_as_of() {
    let client = serve(policy()).await;
    let result = call(&client, "recall", json!({"as_of": "yesterday"})).await;
    let error = envelope(&result);
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "as_of", "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_huge_malformed_as_of_is_refused_without_echoing_it() {
    let client = serve(policy()).await;
    let huge = "x".repeat(2 * 1024 * 1024);
    let result = call(&client, "recall", json!({ "as_of": huge })).await;
    let error = envelope(&result);
    assert_eq!(error["code"], "INVALID_INPUT", "code");
    assert_eq!(error["field"], "as_of");
    let message = error["message"].as_str().expect("a message");
    assert!(message.len() < 1024, "{} bytes", message.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_recall_schema_carries_its_range() {
    let client = serve(policy()).await;
    let recall = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "recall")
        .expect("recall is listed");
    let schema = Value::Object((*recall.input_schema).clone());
    let max_chunks = &schema["properties"]["max_chunks"];
    assert_eq!(max_chunks["maximum"], json!(100), "{schema}");
    assert_eq!(max_chunks["minimum"], json!(1), "{schema}");
    assert_eq!(schema["additionalProperties"], json!(false), "{schema}");
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_annotations_say_it_may_write() {
    let client = serve(policy()).await;
    let recall = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "recall")
        .expect("recall is listed");
    let annotations = recall.annotations.expect("annotated");
    assert_eq!(annotations.read_only_hint, Some(false));
    assert_eq!(annotations.destructive_hint, Some(false));
    assert_eq!(annotations.idempotent_hint, Some(false));
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_does_not_wait_for_a_run_permit() {
    let server = server(policy_with(false, Vec::new(), 1));
    let _held = server
        .run_permits()
        .acquire_owned()
        .await
        .expect("the semaphore is open");
    let client = connect(server).await;
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        call(&client, "recall", json!({"text": ""})),
    )
    .await
    .expect("recall takes no run permit");
    let error = envelope(&result);
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "text", "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_says_text_ranks_only_with_the_semantic_index() {
    let client = serve(policy()).await;
    let recall = tools(&client)
        .await
        .into_iter()
        .find(|t| t.name == "recall")
        .expect("recall is listed");
    let description = recall.description.as_deref().expect("described");
    assert!(description.contains("semantic index"), "{description}");
    assert!(description.contains("ranking"), "{description}");
    let info = client.peer_info().expect("the server introduced itself");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(instructions.contains("semantic index"), "{instructions}");
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_refuses_max_chunks_over_the_ceiling() {
    let client = serve(policy()).await;
    let result = call(&client, "recall", json!({"text": "x", "max_chunks": 101})).await;
    let error = envelope(&result);
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "max_chunks", "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_instructions_mention_recall() {
    let client = serve(policy()).await;
    let info = client.peer_info().expect("the server introduced itself");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(instructions.contains("`recall`"), "{instructions}");
}

fn path_arg(path: &Path) -> Value {
    json!({ "bundle_path": path.to_str().unwrap() })
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_paths_outside_the_roots_all_fail_alike() {
    let dir = tempfile::tempdir().unwrap();
    let tmp: PathBuf = dir.path().canonicalize().unwrap();
    let root = tmp.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(tmp.join("root2/b")).unwrap();
    std::fs::create_dir_all(tmp.join("outside")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(tmp.join("outside"), root.join("link")).unwrap();

    let client = serve(policy_with(false, vec![root.clone()], 4)).await;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut candidates = vec![
        tmp.join("root2/b"),
        root.join("../outside"),
        root.join("missing"),
    ];
    #[cfg(unix)]
    candidates.push(root.join("link"));
    let mut messages = BTreeSet::new();
    let relative = [PathBuf::from("root"), PathBuf::from("./x")];
    for candidate in candidates.iter().chain(&relative) {
        let result = call(&client, "sync", path_arg(candidate)).await;
        let error = envelope(&result);
        assert_eq!(error["code"], "INVALID_INPUT", "{candidate:?}: {error}");
        assert_eq!(error["field"], "bundle_path", "{candidate:?}: {error}");
        messages.insert(error["message"].as_str().unwrap().to_string());
    }
    assert_eq!(messages.len(), 1, "{messages:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tools_carry_their_hints() {
    let dir = tempfile::tempdir().unwrap();
    let client = serve(policy_with(
        true,
        vec![dir.path().canonicalize().unwrap()],
        4,
    ))
    .await;
    let listed = tools(&client).await;
    let hints = |name: &str| {
        listed
            .iter()
            .find(|t| t.name == name)
            .and_then(|t| t.annotations.clone())
            .unwrap_or_else(|| panic!("{name} carries annotations"))
    };
    let status = hints("status");
    assert_eq!(status.read_only_hint, Some(true));
    let run = hints("run");
    assert_eq!(run.destructive_hint, Some(true));
    assert_eq!(run.idempotent_hint, Some(false));
    let query = hints("query");
    assert_eq!(query.read_only_hint, Some(true));
    assert_eq!(query.idempotent_hint, Some(true));
    assert_eq!(query.destructive_hint, Some(false));
    let sync = hints("sync");
    assert_eq!(sync.destructive_hint, Some(true));
    assert_eq!(sync.idempotent_hint, Some(true));
    for tool in READS {
        let read = hints(tool);
        assert_eq!(read.read_only_hint, Some(true), "{tool}");
        assert_eq!(read.idempotent_hint, Some(true), "{tool}");
        assert_eq!(read.destructive_hint, Some(false), "{tool}");
    }

    let client = serve(writes_policy()).await;
    let listed = tools(&client).await;
    for tool in WRITES {
        let hints = listed
            .iter()
            .find(|t| t.name == tool)
            .and_then(|t| t.annotations.clone())
            .unwrap_or_else(|| panic!("{tool} carries annotations"));
        let destructive = matches!(tool, "supersede" | "retract");
        assert_eq!(hints.destructive_hint, Some(destructive), "{tool}");
        assert_eq!(hints.read_only_hint, Some(false), "{tool}");
        assert_eq!(hints.idempotent_hint, Some(false), "{tool}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_names_its_database() {
    let client = serve(policy()).await;
    let info = client.peer_info().expect("the server introduced itself");
    let server_info = info.server_info.as_ref().expect("server info");
    assert_eq!(server_info.name, "gecko-mcp");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(instructions.contains("mcp_unit"), "{instructions}");
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_writes_lists_the_six() {
    let server = server(writes_policy());
    let client = connect(server.clone()).await;
    assert_eq!(names(&client).await, always(&WRITES));
    let info = client.peer_info().expect("server info");
    let instructions = info.instructions.clone().unwrap_or_default();
    for tool in WRITES {
        assert!(
            instructions.contains(&format!("`{tool}`")),
            "{instructions}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_write_schemas_list_only_accepted_values() {
    let client = serve(writes_policy()).await;
    let all = tools(&client).await;
    let schema = |name: &str| {
        let tool = all.iter().find(|t| t.name == name).expect("listed");
        Value::Object((*tool.input_schema).clone())
    };
    let methods = json!(["llm-synthesis", "external-tool", null]);
    assert_eq!(
        schema("derive")["properties"]["method"]["enum"],
        methods,
        "{}",
        schema("derive")
    );
    assert_eq!(schema("supersede")["properties"]["method"]["enum"], methods);
    assert_eq!(
        schema("supersede")["properties"]["mode"]["enum"],
        json!(["world-change", "correction", null])
    );
}

/// The arguments each write tool accepts, minimally.
fn minimal(tool: &str) -> Value {
    match tool {
        "remember" => json!({"text": "t"}),
        "derive" => json!({"text": "t"}),
        "supersede" => json!({"old": "o", "text": "t"}),
        "contest" => json!({"claims": ["a", "b"]}),
        "retract" => json!({"id": "a"}),
        "rests_on" => json!({"resting": "a", "assumptions": ["b"]}),
        other => panic!("{other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_refuse_forged_provenance() {
    let client = serve(writes_policy()).await;
    for tool in WRITES {
        for forged in ["run_id", "actor", "source", "occurred_at", "recorded_from"] {
            let mut arguments = minimal(tool);
            arguments[forged] = json!("forged");
            let result = call(&client, tool, arguments).await;
            let message = assert_invalid_arguments(&result);
            assert!(message.contains(forged), "{tool}/{forged}: {message}");
        }
    }
}

/// The agent write policy's refusal of `method`, as its error displays.
fn policy_refusal(method: &str) -> String {
    let method = gecko_runtime::DerivationMethod::from_str(method).expect("a method");
    match gecko_runtime::WritePolicy::Agent.check_method(method) {
        Err(e) => e.to_string(),
        Ok(()) => panic!("{method:?} is allowed"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn derive_and_supersede_refuse_non_agent_methods_by_policy() {
    let client = serve(writes_policy()).await;
    for method in [
        "human-assertion",
        "type-join",
        "cardinality",
        "functional-dependency",
        "type-db-function",
    ] {
        for tool in ["derive", "supersede"] {
            let mut arguments = minimal(tool);
            arguments["method"] = json!(method);
            let error = envelope(&call(&client, tool, arguments).await);
            assert_eq!(
                error["code"], "ENTRENCHMENT_VIOLATION",
                "{tool}/{method}: {error}"
            );
            assert!(error.get("field").is_none(), "{tool}/{method}: {error}");
            let message = error["message"].as_str().unwrap();
            assert_eq!(
                format!("entrenchment violation: {message}"),
                policy_refusal(method),
                "{tool}/{method}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_method_name_is_invalid_input() {
    let client = serve(writes_policy()).await;
    for tool in ["derive", "supersede"] {
        let mut arguments = minimal(tool);
        arguments["method"] = json!("nonsense");
        let error = envelope(&call(&client, tool, arguments).await);
        assert_eq!(error["code"], "INVALID_INPUT", "{tool}: {error}");
        assert_eq!(error["field"], "method", "{tool}: {error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn supersede_llm_confidence_one_is_refused() {
    let client = serve(writes_policy()).await;
    let error = envelope(
        &call(
            &client,
            "supersede",
            json!({"old": "o", "text": "t", "confidence": 1.0}),
        )
        .await,
    );
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "confidence", "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_mode_is_refused_on_mode() {
    let client = serve(writes_policy()).await;
    let error = envelope(
        &call(
            &client,
            "supersede",
            json!({"old": "o", "text": "t", "mode": "sideways"}),
        )
        .await,
    );
    assert_eq!(error["field"], "mode", "{error}");
}

/// A server on an unreachable address whose config enables `enabled`.
fn server_enabling(policy: ToolPolicy, enabled: &[&str]) -> GeckoMcp {
    let rt = GeckoRuntime::new(
        GeckoConfig {
            extensions: gecko_runtime::config::ExtSel {
                enabled: enabled.iter().map(|e| e.to_string()).collect(),
            },
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    GeckoMcp::new(rt.database("mcp_unit"), policy)
}

/// Every tool name any policy can list.
fn every_tool() -> Vec<&'static str> {
    let mut all = vec!["status", "run", "recall", "query", "sync"];
    all.extend(gecko_mcp::READ_TOOLS);
    all.extend(gecko_mcp::WRITE_TOOLS);
    all.extend(gecko_mcp::CYBER_READ_TOOLS);
    all.extend(gecko_mcp::CYBER_WRITE_TOOLS);
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn the_listed_tools_are_exactly_the_offered_tools() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for allow_query in [false, true] {
        for allow_writes in [false, true] {
            for roots in [Vec::new(), vec![root.clone()]] {
                for enabled in [&[][..], &["cyber"][..]] {
                    let policy = ToolPolicy::new(
                        allow_query,
                        allow_writes,
                        roots.clone(),
                        NonZeroUsize::new(4).unwrap(),
                    )
                    .unwrap();
                    let expected = gecko_mcp::offered_tools(
                        &policy,
                        !enabled.is_empty() && cfg!(feature = "cyber"),
                    );
                    let client = connect(server_enabling(policy, enabled)).await;
                    let case = format!("{allow_query}/{allow_writes}/{roots:?}/{enabled:?}");
                    assert_eq!(names(&client).await, set(&expected), "{case}");
                    let info = client.peer_info().expect("the server introduced itself");
                    let instructions = info.instructions.as_deref().expect("instructions");
                    for name in every_tool() {
                        assert_eq!(
                            instructions.contains(&format!("`{name}`")),
                            expected.contains(&name),
                            "{case}: `{name}` in {instructions}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(feature = "cyber")]
mod cyber {
    use super::*;

    fn cyber_writes() -> GeckoMcp {
        server_enabling(writes_policy(), &["cyber"])
    }

    fn claim_args() -> Value {
        json!({ "logic_id": "detections/d", "technique_id": "T1059.001", "confidence": 0.5 })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_cyber_writes_refuse_human_assertion() {
        let client = connect(cyber_writes()).await;
        for (tool, mut arguments) in [
            ("cyber_claim", claim_args()),
            (
                "cyber_disposition",
                json!({ "logic_id": "detections/d", "verdict": "true-positive" }),
            ),
            (
                "cyber_promote_claim",
                json!({ "belief_id": "mem/bel-x", "confidence": 0.5, "reason": "r" }),
            ),
            (
                "cyber_revise_disposition",
                json!({ "belief_id": "mem/bel-x", "verdict": "true-positive", "reason": "r" }),
            ),
        ] {
            arguments["method"] = json!("human-assertion");
            let error = envelope(&call(&client, tool, arguments).await);
            assert_eq!(error["code"], "ENTRENCHMENT_VIOLATION", "{tool}: {error}");
            assert!(error.get("field").is_none(), "{tool}: {error}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_verdict_is_invalid_input_on_verdict() {
        let client = connect(cyber_writes()).await;
        let error = envelope(
            &call(
                &client,
                "cyber_disposition",
                json!({ "logic_id": "detections/d", "verdict": "maybe" }),
            )
            .await,
        );
        assert_eq!(error["code"], "INVALID_INPUT", "{error}");
        assert_eq!(error["field"], "verdict", "{error}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_overconfident_llm_claim_is_refused_before_connecting() {
        let client = connect(cyber_writes()).await;
        let mut arguments = claim_args();
        arguments["confidence"] = json!(1.0);
        let error = envelope(&call(&client, "cyber_claim", arguments).await);
        assert_eq!(error["code"], "INVALID_INPUT", "{error}");
        assert_eq!(error["field"], "confidence", "{error}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_zero_window_is_invalid_input_on_window() {
        let client = connect(cyber_writes()).await;
        let error = envelope(
            &call(
                &client,
                "cyber_precision",
                json!({ "logic_id": "detections/d", "window": 0 }),
            )
            .await,
        );
        assert_eq!(error["code"], "INVALID_INPUT", "{error}");
        assert_eq!(error["field"], "window", "{error}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_window_is_read_as_the_sandbox_reads_it() {
        let client = connect(cyber_writes()).await;
        for bad in [json!("60"), json!(-1), json!(5.5)] {
            let error = envelope(
                &call(
                    &client,
                    "cyber_precision",
                    json!({ "logic_id": "detections/d", "window": bad }),
                )
                .await,
            );
            assert_eq!(error["code"], "INVALID_INPUT", "{bad}: {error}");
            assert_eq!(error["field"], "window", "{bad}: {error}");
        }
        // A whole float is a window; the call then fails only on the lost server.
        let error = envelope(
            &call(
                &client,
                "cyber_precision",
                json!({ "logic_id": "detections/d", "window": 3600.0 }),
            )
            .await,
        );
        assert_eq!(error["code"], "TYPEDB_UNREACHABLE", "{error}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_config_typo_still_lists_cyber_and_fails_the_call() {
        let client = connect(server_enabling(policy(), &["cyber", "nope"])).await;
        assert!(names(&client).await.contains("cyber_coverage_gaps"));
        let error = envelope(&call(&client, "cyber_coverage_gaps", json!({})).await);
        assert_eq!(error["code"], "CONFIG_ERROR", "{error}");
        assert_eq!(error["field"], "extensions.enabled", "{error}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_verdict_and_window_schemas_name_their_bounds() {
        let client = connect(cyber_writes()).await;
        let listed = tools(&client).await;
        let schema = |name: &str| {
            let tool = listed.iter().find(|t| t.name == name).expect(name);
            Value::Object((*tool.input_schema).clone())
        };
        assert_eq!(
            schema("cyber_disposition")["properties"]["verdict"]["enum"],
            json!(["true-positive", "false-positive", "benign-true"])
        );
        let window = &schema("cyber_precision")["properties"]["window"];
        assert_eq!(window["minimum"], json!(1), "{window}");
        assert_eq!(window["maximum"], json!(3_155_760_000u64), "{window}");
    }
}
