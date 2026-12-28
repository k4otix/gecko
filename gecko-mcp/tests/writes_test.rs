//! The memory write tools and `check` over an in-process transport, against live
//! TypeDB (`localhost:1729`): each tool's success shape in one session run, the
//! refusals an agent meets, and the read tools. Each test uses a throwaway
//! database; the real `gecko` database is never reached.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gecko_mcp::{GeckoMcp, McpConfig, validate_startup};
use gecko_runtime::config::PathEnv;
use gecko_runtime::{
    AssertOpts, BeliefDraft, ConnectionOpts, GeckoConfig, GeckoRuntime, Method,
    ObservationListOpts, ProvenanceSource, Surface, TlsMode,
};
use rmcp::model::{CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest};
use rmcp::service::{PeerRequestOptions, RunningService};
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
            let tokio_rt = tokio::runtime::Runtime::new().expect("runtime");
            tokio_rt.block_on(async {
                let _ = runtime().drop_database(&name).await;
            });
        })
        .join();
    }
}

/// A runtime on the live server with the default config.
fn runtime() -> GeckoRuntime {
    configured("")
}

/// A runtime on the live server with the config `toml`.
fn configured(toml: &str) -> GeckoRuntime {
    let cfg = GeckoConfig::parse(toml, Path::new("/gecko.toml")).expect("a config");
    GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// A `[check.<name>]` table running the shell `script` in `cwd`.
fn check_table(name: &str, script: &str, cwd: &Path) -> String {
    format!(
        "[check.{name}]\ncommand = [\"/bin/sh\", \"-c\", {}]\ncwd = {}\n",
        Value::from(script),
        Value::from(cwd.to_str().expect("a utf-8 path"))
    )
}

async fn connect(server: GeckoMcp) -> RunningService<RoleClient, ()> {
    let (server_half, client_half) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(server_half).await.expect("server starts");
        let _ = running.waiting().await;
    });
    ().serve(client_half).await.expect("client connects")
}

fn params(name: &'static str, arguments: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name)
        .with_arguments(arguments.as_object().expect("an object").clone())
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> CallToolResult {
    client
        .call_tool(params(name, arguments))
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

/// The `error` envelope of a failed tool result.
fn error(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = &result.content[0].as_text().expect("text").text;
    let body: Value = serde_json::from_str(text).expect("json");
    body["error"].clone()
}

fn error_code(result: &CallToolResult) -> String {
    error(result)["code"].as_str().expect("a code").to_string()
}

/// A server on a fresh database with its schema, offering the writes and the checks of
/// `rt`'s config, and a client onto it.
async fn serve(rt: &GeckoRuntime, db: &TestDb) -> RunningService<RoleClient, ()> {
    let handle = rt.database(db.0.clone());
    handle.schema_init(None).await.expect("schema");
    let mcp = McpConfig {
        allow_writes: true,
        ..McpConfig::default()
    };
    let policy = validate_startup(rt.config(), &mcp, &PathEnv::default()).expect("a policy");
    connect(GeckoMcp::new(handle, policy)).await
}

/// A human-stated belief written under the server's actor, outside MCP.
async fn human_belief(rt: &GeckoRuntime, db: &TestDb) -> String {
    let opts = AssertOpts {
        draft: BeliefDraft {
            text: "a human said so".into(),
            method: Some(Method::HumanAssertion),
            confidence: Some(0.9),
            ..BeliefDraft::default()
        },
        proceed: false,
        replaces: None,
        source: ProvenanceSource::Manual,
    };
    let written = rt
        .database(db.0.clone())
        .mem_session(Surface::Http)
        .assert(opts)
        .await
        .expect("assert");
    serde_json::to_value(written).expect("json")["id"]
        .as_str()
        .expect("an id")
        .to_string()
}

fn keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

fn ids(list: &Value, field: &str) -> Vec<String> {
    list.as_array()
        .expect("a list")
        .iter()
        .map(|row| row[field].as_str().expect("an id").to_string())
        .collect()
}

/// catches: a tool wired to another operation, a reply that loses a field, or a write
/// outside the session's run.
#[tokio::test(flavor = "multi_thread")]
async fn each_write_tool_round_trips() {
    let db = TestDb::new("mcp_writes_round");
    let rt = runtime();
    let client = serve(&rt, &db).await;

    let ep = success(&call(&client, "observe", json!({"text": "saw a beacon"})).await);
    assert_eq!(keys(&ep), ["actor", "database", "id", "run_id"]);
    let run_id = ep["run_id"].clone();
    let mine = success(
        &call(
            &client,
            "assert",
            json!({"text": "host a is compromised", "evidence": [ep["id"]], "confidence": 0.5}),
        )
        .await,
    );
    assert_eq!(
        keys(&mine),
        ["actor", "database", "id", "outcome", "replaced", "run_id"]
    );
    assert_eq!(mine["outcome"], "written");
    let ingested = json!({
        "messages": [{"text": "I patched host b", "author": "ana", "at": "2026-01-02T03:04:05Z"}],
        "candidates": [{"text": "host b is patched", "from": [0], "confidence": 0.7}],
    });
    let ingested = success(&call(&client, "ingest", ingested).await);
    assert_eq!(
        keys(&ingested),
        ["actor", "database", "results", "run_id", "uncited_messages"]
    );
    let drawn = &ingested["results"][0];
    assert_eq!(drawn["outcome"], "written", "{ingested}");
    assert_eq!(drawn["related"], Value::Null, "{ingested}");
    let card = success(&call(&client, "belief", json!({"id": drawn["id"]})).await);
    assert_eq!(card["visibility"], "private", "{card}");
    let why = success(&call(&client, "provenance", json!({"id": drawn["id"]})).await);
    assert!(why.to_string().contains("ana: I patched host b"), "{why}");
    let other = success(&call(&client, "assert", json!({"text": "port 22 is open"})).await);
    let ended = success(
        &call(
            &client,
            "end",
            json!({"id": mine["id"], "successor": {"text": "host a was compromised"}}),
        )
        .await,
    );
    assert_eq!(
        keys(&ended),
        [
            "actor",
            "database",
            "edge_id",
            "effective_at",
            "id",
            "run_id",
            "successor",
            "undermined",
            "undermined_more"
        ]
    );
    assert_eq!(ended["id"], mine["id"]);
    let contest = success(
        &call(
            &client,
            "contest",
            json!({"claims": [ended["successor"], other["id"]]}),
        )
        .await,
    );
    assert_eq!(
        keys(&contest),
        ["actor", "anomaly", "database", "edge_id", "run_id"]
    );
    let rests = success(
        &call(
            &client,
            "rests_on",
            json!({"resting": other["id"], "assumptions": [ended["successor"]]}),
        )
        .await,
    );
    assert_eq!(rests["edges"][0]["assumption"], ended["successor"]);
    assert!(rests["edges"][0]["edge_id"].is_string(), "{rests}");
    let gone = success(
        &call(
            &client,
            "end",
            json!({"id": ended["successor"], "reason": "cleaned"}),
        )
        .await,
    );
    assert_eq!(gone["successor"], Value::Null);
    assert_eq!(
        ids(&gone["undermined"], "id"),
        [other["id"].as_str().unwrap()]
    );
    let back = success(&call(&client, "withdraw", json!({"id": gone["edge_id"]})).await);
    assert_eq!(back["kind"], "ending", "{back}");
    assert_eq!(back["restored"], ended["successor"], "{back}");
    for result in [
        &mine, &ingested, &other, &ended, &contest, &rests, &gone, &back,
    ] {
        assert_eq!(result["run_id"], run_id);
    }
}

/// catches: `effective_at` or `same_claim` dropped on the way to the ledger, or `replaces`
/// writing a belief without ending the named one.
#[tokio::test(flavor = "multi_thread")]
async fn end_and_assert_forward_how_the_old_belief_ended() {
    let db = TestDb::new("mcp_writes_end");
    let rt = runtime();
    let client = serve(&rt, &db).await;
    let assert = async |text: &str| {
        success(&call(&client, "assert", json!({"text": text})).await)["id"].clone()
    };
    let card = async |id: &Value| success(&call(&client, "belief", json!({"id": id})).await);

    let reworded = assert("the disk is full").await;
    let ended = success(
        &call(
            &client,
            "end",
            json!({"id": reworded, "same_claim": true,
                   "successor": {"text": "the disk has no free space"}}),
        )
        .await,
    );
    assert_eq!(card(&reworded).await["ending"]["same_claim"], true);

    let at = "2031-01-01T00:00:00Z";
    let timed = success(
        &call(
            &client,
            "end",
            json!({"id": ended["successor"], "effective_at": at}),
        )
        .await,
    );
    assert_eq!(timed["effective_at"], at, "{timed}");

    let wrong = assert("the gateway is patched").await;
    let replaced = success(
        &call(
            &client,
            "assert",
            json!({"text": "the gateway is unpatched", "replaces": wrong}),
        )
        .await,
    );
    assert_eq!(replaced["replaced"]["id"], wrong, "{replaced}");
    assert!(replaced["replaced"]["edge_id"].is_string(), "{replaced}");
    let ending = card(&wrong).await["ending"].clone();
    assert_eq!(ending["successor"], replaced["id"], "{ending}");
}

/// catches: a session with a person's authority, or a refusal that stops a model from
/// disputing what it may not end.
#[tokio::test(flavor = "multi_thread")]
async fn a_humans_belief_can_be_contested_but_not_ended() {
    let db = TestDb::new("mcp_writes_human");
    let rt = runtime();
    let client = serve(&rt, &db).await;
    let held = human_belief(&rt, &db).await;
    for (tool, arguments) in [
        ("end", json!({"id": held})),
        (
            "end",
            json!({"id": held, "successor": {"text": "an agent disagrees"}}),
        ),
        (
            "assert",
            json!({"text": "an agent disagrees", "replaces": held}),
        ),
    ] {
        let result = call(&client, tool, arguments.clone()).await;
        assert_eq!(
            error_code(&result),
            "ENTRENCHMENT_VIOLATION",
            "{tool} {arguments}"
        );
    }
    let mine = success(&call(&client, "assert", json!({"text": "an agent disagrees"})).await);
    success(&call(&client, "contest", json!({"claims": [held, mine["id"]]})).await);
}

/// catches: a check whose receipt the session cannot cite or list, so that no belief over
/// MCP could be tool-derived, and a failed command reported as a failed call.
#[tokio::test(flavor = "multi_thread")]
async fn citing_a_check_of_the_session_makes_a_belief_tool_derived() {
    let db = TestDb::new("mcp_writes_check");
    let cwd = tempfile::tempdir().expect("tempdir");
    let rt = configured(&format!(
        "{}{}",
        check_table("unit", "echo passed", cwd.path()),
        check_table("lint", "echo broken; exit 3", cwd.path()),
    ));
    let client = serve(&rt, &db).await;
    let observed = async || success(&call(&client, "observations", json!({})).await);
    assert_eq!(observed().await, json!({"observations": []}));

    let unit = success(&call(&client, "check", json!({"name": "unit"})).await);
    assert_eq!(
        keys(&unit),
        [
            "exit_code",
            "observation",
            "outcome",
            "output_tail",
            "timed_out"
        ]
    );
    assert_eq!(unit["outcome"], "ok", "{unit}");
    assert_eq!(unit["output_tail"], "passed\n", "{unit}");
    let lint = success(&call(&client, "check", json!({"name": "lint"})).await);
    assert_eq!(lint["outcome"], "error", "{lint}");
    assert_eq!(lint["exit_code"], 3, "{lint}");
    let listed = observed().await;
    assert_eq!(
        ids(&listed["observations"], "id"),
        [&unit, &lint].map(|c| c["observation"].as_str().unwrap().to_string()),
        "{listed}"
    );

    let tool = success(
        &call(
            &client,
            "assert",
            json!({"text": "the tests pass", "evidence": [unit["observation"]]}),
        )
        .await,
    );
    let card = success(&call(&client, "belief", json!({"id": tool["id"]})).await);
    assert_eq!(card["entrenchment"], "tool-derived", "{card}");

    let lower = call(
        &client,
        "end",
        json!({"id": tool["id"], "successor": {"text": "the tests fail"}}),
    )
    .await;
    assert_eq!(error_code(&lower), "ENTRENCHMENT_VIOLATION");
    success(
        &call(
            &client,
            "end",
            json!({"id": tool["id"],
                   "successor": {"text": "the tests still pass",
                                 "evidence": [unit["observation"]]}}),
        )
        .await,
    );

    let unknown = error(&call(&client, "check", json!({"name": "nope"})).await);
    assert_eq!(unknown["code"], "NOT_FOUND", "{unknown}");
    assert_eq!(unknown["field"], "name", "{unknown}");
}

/// Waits until `path` exists, failing after `within`.
async fn appears(path: &Path, within: Duration) {
    let deadline = Instant::now() + within;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// catches: a check that runs on after its client gave up, or whose receipt is stored
/// all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_check_stops_and_records_nothing() {
    let db = TestDb::new("mcp_writes_cancel");
    let cwd = tempfile::tempdir().expect("tempdir");
    let rt = configured(&format!(
        "{}{}",
        check_table(
            "slow",
            "trap 'touch stopped; exit 1' TERM; touch started; sleep 60 & wait",
            cwd.path()
        ),
        check_table("quick", "true", cwd.path()),
    ));
    let client = serve(&rt, &db).await;

    let request = CallToolRequest::new(params("check", json!({"name": "slow"})));
    let pending = client
        .peer()
        .send_cancellable_request(
            ClientRequest::CallToolRequest(request),
            PeerRequestOptions::no_options(),
        )
        .await
        .expect("sent");
    appears(&cwd.path().join("started"), Duration::from_secs(20)).await;
    pending.cancel(None).await.expect("cancelled");
    appears(&cwd.path().join("stopped"), Duration::from_secs(20)).await;

    // A later check is recorded after anything the cancelled one would have written.
    let quick = success(&call(&client, "check", json!({"name": "quick"})).await);
    let stored = rt
        .database(db.0.clone())
        .observation_list(ObservationListOpts::default())
        .await
        .expect("observations");
    let stored = serde_json::to_value(stored).expect("json");
    assert_eq!(
        ids(&stored["observations"], "id"),
        [quick["observation"].as_str().unwrap()],
        "{stored}"
    );
}

/// catches: the filter accepted and dropped.
#[tokio::test(flavor = "multi_thread")]
async fn beliefs_can_be_filtered_by_what_they_cite() {
    let db = TestDb::new("mcp_writes_cites");
    let rt = runtime();
    let client = serve(&rt, &db).await;
    let said = json!({
        "messages": [{"text": "I patched host b"}],
        "candidates": [{"text": "host b is patched", "from": [0]}],
    });
    let ingested = success(&call(&client, "ingest", said).await);
    let drawn = ingested["results"][0]["id"].as_str().expect("an id");
    success(&call(&client, "assert", json!({"text": "port 22 is open"})).await);

    let cites = json!({"cites": "episode"});
    let listed = success(&call(&client, "beliefs", cites).await);
    assert_eq!(ids(&listed["beliefs"], "id"), [drawn], "{listed}");
    let refused = error(&call(&client, "beliefs", json!({"cites": "belief"})).await);
    assert_eq!(refused["code"], "INVALID_INPUT", "{refused}");
    assert_eq!(refused["field"], "cites", "{refused}");
}

/// catches: a filter of `recall` accepted and dropped.
#[tokio::test(flavor = "multi_thread")]
async fn recall_forwards_its_filters() {
    let db = TestDb::new("mcp_writes_recall");
    let cwd = tempfile::tempdir().expect("tempdir");
    let rt = configured(&check_table("unit", "true", cwd.path()));
    let client = serve(&rt, &db).await;
    let unit = success(&call(&client, "check", json!({"name": "unit"})).await);
    let assert = async |arguments: Value| {
        success(&call(&client, "assert", arguments).await)["id"]
            .as_str()
            .expect("an id")
            .to_string()
    };
    let tool = assert(json!({"text": "a", "evidence": [unit["observation"]]})).await;
    let left = assert(json!({"text": "b"})).await;
    let right = assert(json!({"text": "c"})).await;
    success(&call(&client, "contest", json!({"claims": [left, right]})).await);

    let recalled = async |filter: Value| {
        let mut arguments = json!({"text": "x"});
        for (key, value) in filter.as_object().expect("an object") {
            arguments[key] = value.clone();
        }
        let out = success(&call(&client, "recall", arguments).await);
        let mut found = ids(&out["chunks"], "id");
        found.sort();
        found
    };
    let mut all = vec![tool.clone(), left, right];
    all.sort();
    assert_eq!(recalled(json!({})).await, all);
    assert_eq!(
        recalled(json!({"min_tier": "tool-derived"})).await,
        std::slice::from_ref(&tool)
    );
    assert_eq!(recalled(json!({"exclude_contested": true})).await, [tool]);
    let unknown = json!({"text": "calm", "edge_kind": "nope"});
    let refused = error(&call(&client, "recall", unknown).await);
    assert_eq!(refused["field"], "edge_kind", "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_read_tools_answer() {
    let rt = runtime();
    let db = TestDb::new("mcp_reads_inproc");
    let client = serve(&rt, &db).await;
    let written = success(&call(&client, "assert", json!({"text": "the sky is blue"})).await);
    let id = written["id"].clone();

    let listed = success(&call(&client, "beliefs", json!({"limit": 5})).await);
    assert_eq!(listed["beliefs"][0]["id"], id, "{listed}");
    assert_eq!(listed["has_more"], false, "{listed}");
    let card = success(&call(&client, "belief", json!({"id": id})).await);
    assert_eq!(card["entrenchment"], "llm", "{card}");
    assert_eq!(card["method"], "llm-synthesis", "{card}");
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
async fn assert_and_end_take_visibility() {
    let db = TestDb::new("mcp_writes_vis");
    let rt = runtime();
    let client = serve(&rt, &db).await;

    let asserted = success(
        &call(
            &client,
            "assert",
            json!({"text": "the gateway is patched", "visibility": "team"}),
        )
        .await,
    );
    let ended = success(
        &call(
            &client,
            "end",
            json!({"id": asserted["id"],
                   "successor": {"text": "patched and rebooted", "visibility": null}}),
        )
        .await,
    );
    let successor = ended["successor"].clone();
    let team = success(
        &call(
            &client,
            "beliefs",
            json!({"visibility": "team", "state": "asserted"}),
        )
        .await,
    );
    assert_eq!(
        ids(&team["beliefs"], "id"),
        [successor.as_str().unwrap()],
        "{team}"
    );

    let narrowed = error(
        &call(
            &client,
            "end",
            json!({"id": successor,
                   "successor": {"text": "kept to myself", "visibility": "private"}}),
        )
        .await,
    );
    assert_eq!(narrowed["code"], "INVALID_INPUT", "{narrowed}");
    assert_eq!(narrowed["field"], "successor.visibility", "{narrowed}");

    let private = success(&call(&client, "assert", json!({"text": "mine alone"})).await);
    let widened = success(
        &call(
            &client,
            "end",
            json!({"id": private["id"],
                   "successor": {"text": "for the team", "visibility": "team"}}),
        )
        .await,
    );
    let team = success(
        &call(
            &client,
            "beliefs",
            json!({"visibility": "team", "state": "asserted"}),
        )
        .await,
    );
    assert!(
        ids(&team["beliefs"], "id").contains(&widened["successor"].as_str().unwrap().to_string()),
        "{team}"
    );
}

/// catches: an agent's own conclusion stored as certain, which nothing before the write
/// can refuse: only its evidence says how it came about.
#[tokio::test(flavor = "multi_thread")]
async fn certainty_without_a_cited_call_is_refused() {
    let db = TestDb::new("mcp_writes_certain");
    let rt = runtime();
    let client = serve(&rt, &db).await;
    let held = success(&call(&client, "assert", json!({"text": "maybe"})).await);
    for (tool, arguments, field) in [
        (
            "assert",
            json!({"text": "surely", "confidence": 1.0}),
            "confidence",
        ),
        (
            "assert",
            json!({"text": "surely", "confidence": 1.0, "replaces": held["id"]}),
            "confidence",
        ),
        (
            "end",
            json!({"id": held["id"], "successor": {"text": "surely", "confidence": 1.0}}),
            "successor.confidence",
        ),
    ] {
        let refused = error(&call(&client, tool, arguments).await);
        assert_eq!(refused["code"], "INVALID_INPUT", "{tool}: {refused}");
        assert_eq!(refused["field"], field, "{tool}: {refused}");
        let message = refused["message"].as_str().expect("a message");
        assert!(
            message.contains("confidence below 1.0"),
            "{tool}: {refused}"
        );
    }
}

/// catches: another surface's field name in a tool's answer, or a missing belief
/// reported as one above the agent's tier.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_id_is_not_found_by_the_tools_own_name() {
    let db = TestDb::new("mcp_writes_gone");
    let rt = runtime();
    let client = serve(&rt, &db).await;
    let gone = "mem/bel/NOPE";
    for (tool, arguments, field) in [
        (
            "assert",
            json!({"text": "a revision", "replaces": gone}),
            "replaces",
        ),
        ("end", json!({"id": gone}), "id"),
        ("withdraw", json!({"id": gone}), "id"),
    ] {
        let refused = error(&call(&client, tool, arguments).await);
        assert_eq!(refused["code"], "NOT_FOUND", "{tool}: {refused}");
        assert_eq!(refused["field"], field, "{tool}: {refused}");
    }
}
